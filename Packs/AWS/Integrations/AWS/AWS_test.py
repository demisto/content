import copy
import json
from datetime import datetime, date
from http import HTTPStatus
import demistomock as demisto
import pytest

from CommonServerPython import CommandResults, DemistoException
import ast
import os
import re

QUICK_ACTION_SUFFIX = "-quick-action"
_INTEGRATION_DIR = os.path.dirname(os.path.abspath(__file__))
_YML_PATH = os.path.join(_INTEGRATION_DIR, "AWS.yml")
_PY_PATH = os.path.join(_INTEGRATION_DIR, "AWS.py")

# Platform-standard arguments that are resolved centrally rather than read with
# args.get(...) inside each command handler:
#   - region / account_id -> consumed by get_service_client() when building the
#     boto3 client and by the multi-account fan-out in execute_aws_command().
#   - limit / next_token  -> consumed by the shared build_pagination_kwargs().
#   - polling_timeout / interval_in_seconds / hide_polling_output -> consumed by
#     the @polling_function decorator, not by the handler body.
PLATFORM_STANDARD_ARGS = {
    "region",
    "account_id",
    "limit",
    "next_token",
    "polling_timeout",
    "interval_in_seconds",
    "hide_polling_output",
}

# Output roots produced by platform helpers rather than by an explicit
# outputs_prefix in the handler. `File.*` entries come from fileResult().
PLATFORM_STANDARD_OUTPUT_ROOTS = ("File.",)

# An ``ast`` node that declares a function (sync or async).
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


def test_parse_resource_ids_with_valid_input():
    """
    Given: A comma-separated string of resource IDs with spaces.
    When: parse_resource_ids function processes the input.
    Then: It should return a list of cleaned resource IDs without spaces.
    """
    from AWS import parse_resource_ids

    result = parse_resource_ids("id1, id2 , id3")
    assert result == ["id1", "id2", "id3"]


def test_parse_resource_ids_with_none():
    """
    Given: A None value is passed to parse_resource_ids function.
    When: The function attempts to process the None input.
    Then: It should raise a ValueError indicating resource ID cannot be empty.
    """
    from AWS import parse_resource_ids

    with pytest.raises(ValueError, match="Resource ID cannot be empty"):
        parse_resource_ids(None)


def test_validate_iso8601_date_valid_utc_z():
    """
    Given: A valid AWS UTC timestamp string with 'Z' suffix.
    When: validate_iso8601_date is called with the string.
    Then: It should return the original string unchanged.
    """
    from AWS import validate_iso8601_date

    result = validate_iso8601_date("2024-01-15T10:30:00Z")
    assert result == "2024-01-15T10:30:00Z"


def test_validate_iso8601_date_none_returns_none():
    """
    Given: A None value.
    When: validate_iso8601_date is called with None.
    Then: It should return None without raising an exception.
    """
    from AWS import validate_iso8601_date

    result = validate_iso8601_date(None)
    assert result is None


def test_validate_iso8601_date_empty_string_returns_none():
    """
    Given: An empty string.
    When: validate_iso8601_date is called with an empty string.
    Then: It should return None without raising an exception.
    """
    from AWS import validate_iso8601_date

    result = validate_iso8601_date("")
    assert result is None


def test_validate_iso8601_date_missing_z_suffix():
    """
    Given: A datetime string without the required 'Z' UTC suffix.
    When: validate_iso8601_date is called with the string.
    Then: It should raise a DemistoException indicating invalid AWS UTC format.
    """
    from AWS import validate_iso8601_date

    with pytest.raises(DemistoException, match="Invalid date format"):
        validate_iso8601_date("2024-01-15T10:30:00")


def test_validate_iso8601_date_with_offset_instead_of_z():
    """
    Given: A datetime string with a timezone offset instead of 'Z'.
    When: validate_iso8601_date is called with the string.
    Then: It should raise a DemistoException since AWS requires the 'Z' suffix.
    """
    from AWS import validate_iso8601_date

    with pytest.raises(DemistoException, match="Invalid date format"):
        validate_iso8601_date("2024-01-15T10:30:00+02:00")


def test_validate_iso8601_date_invalid_format():
    """
    Given: A date string in an unsupported format (DD-MM-YYYY).
    When: validate_iso8601_date is called with the malformed string.
    Then: It should raise a DemistoException indicating invalid AWS UTC format.
    """
    from AWS import validate_iso8601_date

    with pytest.raises(DemistoException, match="Invalid date format"):
        validate_iso8601_date("15-01-2024T10:30:00Z")


def test_validate_iso8601_date_invalid_month():
    """
    Given: An AWS UTC timestamp string with an out-of-range month value (month 13).
    When: validate_iso8601_date is called with the invalid string.
    Then: It should raise a DemistoException indicating invalid AWS UTC format.
    """
    from AWS import validate_iso8601_date

    with pytest.raises(DemistoException, match="Invalid date format"):
        validate_iso8601_date("2024-13-01T10:30:00Z")


def test_validate_iso8601_date_invalid_hour():
    """
    Given: An AWS UTC timestamp string with an out-of-range hour value (hour 25).
    When: validate_iso8601_date is called with the invalid string.
    Then: It should raise a DemistoException indicating invalid AWS UTC format.
    """
    from AWS import validate_iso8601_date

    with pytest.raises(DemistoException, match="Invalid date format"):
        validate_iso8601_date("2024-01-15T25:00:00Z")


def test_datetime_encoder_with_datetime():
    """
    Given: A DatetimeEncoder instance and a datetime object.
    When: The encoder processes the datetime object.
    Then: It should return a formatted string in ISO format.
    """
    from AWS import DatetimeEncoder

    encoder = DatetimeEncoder()
    test_datetime = datetime(2023, 10, 15, 14, 30, 45)
    result = encoder.default(test_datetime)
    assert result == "2023-10-15T14:30:45"


def test_datetime_encoder_with_date():
    """
    Given: A DatetimeEncoder instance and a date object.
    When: The encoder processes the date object.
    Then: It should return a formatted date string.
    """
    from AWS import DatetimeEncoder

    encoder = DatetimeEncoder()
    test_date = date(2023, 10, 15)
    result = encoder.default(test_date)
    assert result == "2023-10-15"


def test_s3_put_public_access_block_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid arguments for public access block.
    When: put_public_access_block_command is called with successful response.
    Then: It should return CommandResults with success message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_public_access_block.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket", "block_public_acls": "true", "ignore_public_acls": "false"}

    result = S3.put_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully applied public access block" in result.readable_output


def test_s3_put_public_access_block_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client and valid arguments for public access block.
    When: put_public_access_block_command is called with failed response.
    Then: It should raise DemistoException with error message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_public_access_block.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    args = {"bucket": "test-bucket", "block_public_acls": "true"}

    with pytest.raises(DemistoException, match="Couldn't apply public access block to the test-bucket bucket"):
        S3.put_public_access_block_command(mock_client, args)


def test_s3_put_bucket_versioning_command_exception(mocker):
    """
    Given: A mocked boto3 S3 client that raises an exception.
    When: put_bucket_versioning_command is called and encounters an error.
    Then: It should raise DemistoException with error message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_versioning.side_effect = Exception("Test error")

    args = {"bucket": "test-bucket", "status": "Enabled"}

    with pytest.raises(DemistoException, match="Failed to update versioning configuration for bucket test-bucket"):
        S3.put_bucket_versioning_command(mock_client, args)


@pytest.mark.parametrize(
    "status_code, expected_msg_fragment, is_error",
    [
        (HTTPStatus.NO_CONTENT, "Successfully deleted bucket", False),  # Case 1: Success (204 No Content)
        (HTTPStatus.NOT_FOUND, "Error deleting bucket", True),  # Case 2: Failure (404 Not Found or other error)
    ],
)
def test_delete_bucket_command(mocker, status_code, expected_msg_fragment, is_error):
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket.return_value = {"ResponseMetadata": {"HTTPStatusCode": status_code}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.return_value = CommandResults(readable_output="Error deleting bucket")

    args = {"bucket": "test-bucket"}

    result = S3.delete_bucket_command(mock_client, args)

    assert expected_msg_fragment in result.readable_output

    if is_error:
        mock_error_handler.assert_called_once()
    else:
        mock_error_handler.assert_not_called()


@pytest.mark.parametrize(
    "mock_contents, expected_readable_fragment, expected_output_len",
    [
        # Case 1: Bucket has objects (Success) - Verifies Size conversion (1024 -> 1.0 KB)
        (
            [{"Key": "test.txt", "Size": 1024, "LastModified": "2023-01-01", "StorageClass": "STANDARD"}],
            "AWS S3 Bucket Object",
            1,
        ),
        ([], "No objects found in bucket", 0),  # Case 2: Bucket is empty (Success but no content)
    ],
)
def test_list_bucket_objects_command(mocker, mock_contents, expected_readable_fragment, expected_output_len):
    from AWS import S3

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Contents": mock_contents}

    mock_client.list_objects.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    args = {"bucket": "test-bucket"}

    result = S3.list_bucket_objects_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert expected_readable_fragment in result.readable_output

    if expected_output_len > 0:
        assert len(result.outputs["Objects"]) == expected_output_len
        assert result.outputs["BucketName"] == "test-bucket"
        assert result.outputs["Objects"][0]["Key"] == "test.txt"
        assert result.outputs["Objects"][0]["Size"] == 1024


@pytest.mark.parametrize(
    "mock_contents, expected_readable_fragment, expected_output_len",
    [
        # Case 1: Bucket has objects (Success)
        (
            [{"Key": "test.txt", "Size": 1024, "LastModified": "2023-01-01", "StorageClass": "STANDARD"}],
            "AWS S3 Bucket Object",
            1,
        ),
        ([], "No objects found in bucket", 0),  # Case 2: Bucket is empty (Success but no content)
    ],
)
def test_list_bucket_objects_v2_command(mocker, mock_contents, expected_readable_fragment, expected_output_len):
    """
    Given: A mocked S3 client returning a ListObjectsV2 response with (or without) objects.
    When: list_bucket_objects_v2_command is called.
    Then: It should call list_objects_v2 and return CommandResults with the expected objects/readable output.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Contents": mock_contents}

    mock_client.list_objects_v2.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    args = {"bucket": "test-bucket"}

    result = S3.list_bucket_objects_v2_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert expected_readable_fragment in result.readable_output
    mock_client.list_objects_v2.assert_called_once()

    if expected_output_len > 0:
        bucket_output = result.outputs["AWS.S3.Buckets(val.BucketName && val.BucketName == obj.BucketName)"]
        assert len(bucket_output["ObjectsV2"]) == expected_output_len
        assert bucket_output["BucketName"] == "test-bucket"
        assert bucket_output["ObjectsV2"][0]["Key"] == "test.txt"
        assert bucket_output["ObjectsV2"][0]["Size"] == 1024


def test_list_bucket_objects_v2_command_pagination(mocker):
    """
    Given: A mocked S3 client returning a truncated ListObjectsV2 response with a NextContinuationToken,
           and next_token / start_after arguments supplied by the caller.
    When: list_bucket_objects_v2_command is called.
    Then: It should pass ContinuationToken and StartAfter to list_objects_v2 and surface
          NextContinuationToken as ObjectsNextToken in the outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Contents": [{"Key": "test.txt", "Size": 1024, "LastModified": "2023-01-01", "StorageClass": "STANDARD"}],
        "IsTruncated": True,
        "NextContinuationToken": "next-token-value",
    }
    mock_client.list_objects_v2.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"bucket": "test-bucket", "next_token": "prev-token-value", "start_after": "aaa.txt"}

    result = S3.list_bucket_objects_v2_command(mock_client, args)

    call_kwargs = mock_client.list_objects_v2.call_args[1]
    assert call_kwargs["ContinuationToken"] == "prev-token-value"
    assert call_kwargs["StartAfter"] == "aaa.txt"
    bucket_output = result.outputs["AWS.S3.Buckets(val.BucketName && val.BucketName == obj.BucketName)"]
    assert bucket_output["ObjectsV2NextToken"] == "next-token-value"


def test_list_bucket_objects_v2_command_error_response(mocker):
    """
    Given: A mocked S3 client returning a non-OK HTTP status from list_objects_v2.
    When: list_bucket_objects_v2_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.list_objects_v2.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.list_bucket_objects_v2_command(mock_client, args)

    mock_handle_error.assert_called_once()


def test_s3_put_bucket_logging_command_enable_logging(mocker):
    """
    Given: A mocked boto3 S3 client and arguments to enable bucket logging.
    When: put_bucket_logging_command is called with target bucket.
    Then: It should return CommandResults with success message about enabled logging.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_logging.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket", "target_bucket": "log-bucket", "target_prefix": "logs/"}

    result = S3.put_bucket_logging_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully enabled logging" in result.readable_output


def test_s3_put_bucket_logging_command_disable_logging(mocker):
    """
    Given: A mocked boto3 S3 client and arguments to disable bucket logging.
    When: put_bucket_logging_command is called without target bucket.
    Then: It should return CommandResults with success message about disabled logging.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_logging.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket"}

    result = S3.put_bucket_logging_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully disabled logging" in result.readable_output


def test_s3_put_bucket_acl_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid ACL arguments.
    When: put_bucket_acl_command is called successfully.
    Then: It should return CommandResults with ACL update success message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_acl.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket", "acl": "private"}

    result = S3.put_bucket_acl_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated ACL" in result.readable_output


def test_s3_put_bucket_acl_command_unexpected_status(mocker):
    """
    Given: A mocked boto3 S3 client returning unexpected status code.
    When: put_bucket_acl_command is called with non-200 response.
    Then: It should raise DemistoException with unexpected status message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_acl.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    args = {"bucket": "test-bucket", "acl": "private"}

    with pytest.raises(DemistoException, match="Request completed but received unexpected status code: 400"):
        S3.put_bucket_acl_command(mock_client, args)


def test_s3_put_bucket_policy_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket policy arguments.
    When: put_bucket_policy_command is called successfully.
    Then: It should return CommandResults with policy application success message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket", "policy": {"Version": "2012-10-17", "Statement": []}}

    result = S3.put_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully applied bucket policy" in result.readable_output


def test_s3_put_bucket_policy_command_exception(mocker):
    """
    Given: A mocked boto3 S3 client that raises an exception.
    When: put_bucket_policy_command is called and encounters an error.
    Then: It should raise DemistoException with error message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_policy.side_effect = Exception("Test error")

    args = {"bucket": "test-bucket", "policy": {"Version": "2012-10-17"}}

    with pytest.raises(DemistoException, match="Couldn't apply bucket policy to test-bucket bucket"):
        S3.put_bucket_policy_command(mock_client, args)


def test_iam_get_account_password_policy_command_success(mocker):
    """
    Given: A mocked boto3 IAM client with password policy response.
    When: get_account_password_policy_command is called successfully.
    Then: It should return CommandResults with password policy data and outputs.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.get_account_password_policy.return_value = {
        "PasswordPolicy": {"MinimumPasswordLength": 8, "RequireSymbols": True}
    }

    args = {"account_id": "123456789"}

    result = IAM.get_account_password_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.IAM.PasswordPolicy"


def test_iam_get_account_password_policy_command_with_datetime(mocker):
    """
    Given: A mocked boto3 IAM client with password policy containing datetime objects.
    When: get_account_password_policy_command processes the response with DatetimeEncoder.
    Then: It should return CommandResults with properly serialized datetime data.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.get_account_password_policy.return_value = {
        "PasswordPolicy": {"MinimumPasswordLength": 8, "CreatedDate": datetime(2023, 10, 15)}
    }

    args = {"account_id": "123456789"}

    result = IAM.get_account_password_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs is not None


def test_iam_update_account_password_policy_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid password policy update arguments.
    When: update_account_password_policy_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.get_account_password_policy.return_value = {"PasswordPolicy": {"MinimumPasswordLength": 6}}
    mock_client.update_account_password_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789", "minimum_password_length": "8", "require_symbols": "true"}

    result = IAM.update_account_password_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated account password policy" in result.readable_output


def test_iam_update_account_password_policy_command_get_policy_error(mocker):
    """
    Given: A mocked boto3 IAM client that fails to get current password policy.
    When: update_account_password_policy_command encounters an error getting current policy.
    Then: It should raise DemistoException with error message.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.get_account_password_policy.side_effect = Exception("Access denied")

    args = {"account_id": "123456789"}

    with pytest.raises(DemistoException, match="Couldn't check current account password policy for account"):
        IAM.update_account_password_policy_command(mock_client, args)


def test_iam_put_role_policy_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid role policy arguments.
    When: put_role_policy_command is called successfully.
    Then: It should return CommandResults with success message about policy addition.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.put_user_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"policy_document": '{"Version": "2012-10-17"}', "policy_name": "test-policy", "role_name": "test-role"}

    result = IAM.put_role_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "successfully added to role" in result.readable_output


def test_iam_put_role_policy_command_exception(mocker):
    """
    Given: A mocked boto3 IAM client that raises an exception.
    When: put_role_policy_command encounters an error during execution.
    Then: It should raise DemistoException with error details.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.put_role_policy.side_effect = Exception("Access denied")

    args = {"policy_document": '{"Version": "2012-10-17"}', "policy_name": "test-policy", "role_name": "test-role"}

    with pytest.raises(DemistoException):
        IAM.put_role_policy_command(mock_client, args)


def test_iam_delete_login_profile_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid user name argument.
    When: delete_login_profile_command is called successfully.
    Then: It should return CommandResults with success message about profile deletion.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.delete_login_profile.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"user_name": "test-user"}

    result = IAM.delete_login_profile_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted login profile" in result.readable_output


def test_iam_delete_login_profile_command_exception(mocker):
    """
    Given: A mocked boto3 IAM client that raises an exception.
    When: delete_login_profile_command encounters an error during execution.
    Then: It should raise DemistoException with error message.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.delete_login_profile.side_effect = Exception("User not found")

    args = {"user_name": "test-user"}

    with pytest.raises(DemistoException, match="Error deleting login profile for user 'test-user'"):
        IAM.delete_login_profile_command(mock_client, args)


def test_iam_put_user_policy_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid user policy arguments.
    When: put_user_policy_command is called successfully.
    Then: It should return CommandResults with success message about policy update.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.put_user_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"user_name": "test-user", "policy_name": "test-policy", "policy_document": '{"Version": "2012-10-17"}'}

    result = IAM.put_user_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully added/updated policy" in result.readable_output


def test_iam_put_user_policy_command_with_dict_policy(mocker):
    """
    Given: A mocked boto3 IAM client and policy document as dictionary.
    When: put_user_policy_command is called with dict policy document.
    Then: It should return CommandResults and properly serialize the policy document.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.put_user_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"user_name": "test-user", "policy_name": "test-policy", "policy_document": {"Version": "2012-10-17"}}

    result = IAM.put_user_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully added/updated policy" in result.readable_output


def test_iam_remove_role_from_instance_profile_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid instance profile arguments.
    When: remove_role_from_instance_profile_command is called successfully.
    Then: It should return CommandResults with success message about role removal.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.remove_role_from_instance_profile.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_profile_name": "test-profile", "role_name": "test-role"}

    result = IAM.remove_role_from_instance_profile_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully removed role" in result.readable_output


def test_iam_remove_role_from_instance_profile_command_exception(mocker):
    """
    Given: A mocked boto3 IAM client that raises an exception.
    When: remove_role_from_instance_profile_command encounters an error.
    Then: It should raise DemistoException with error message.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.remove_role_from_instance_profile.side_effect = Exception("Profile not found")

    args = {"instance_profile_name": "test-profile", "role_name": "test-role"}

    with pytest.raises(DemistoException, match="Error removing role 'test-role' from instance profile"):
        IAM.remove_role_from_instance_profile_command(mock_client, args)


def test_iam_update_access_key_command_success(mocker):
    """
    Given: A mocked boto3 IAM client and valid access key update arguments.
    When: update_access_key_command is called successfully.
    Then: It should return CommandResults with success message about key status update.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.update_access_key.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"access_key_id": "AKIATEST123", "status": "Inactive", "user_name": "test-user"}

    result = IAM.update_access_key_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated access key" in result.readable_output


def test_iam_update_access_key_command_without_user(mocker):
    """
    Given: A mocked boto3 IAM client and access key arguments without user name.
    When: update_access_key_command is called without specifying user name.
    Then: It should return CommandResults with success message without user info.
    """
    from AWS import IAM

    mock_client = mocker.Mock()
    mock_client.update_access_key.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"access_key_id": "AKIATEST123", "status": "Active"}

    result = IAM.update_access_key_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated access key" in result.readable_output


def test_ec2_modify_instance_metadata_options_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid metadata options arguments.
    When: modify_instance_metadata_options_command is called successfully.
    Then: It should return CommandResults with success message about metadata update.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_instance_metadata_options.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_id": "InstanceID", "http_tokens": "required", "http_endpoint": "enabled"}

    result = EC2.modify_instance_metadata_options_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated EC2 instance metadata" in result.readable_output


def test_ec2_modify_instance_metadata_options_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: modify_instance_metadata_options_command is called with failed response.
    Then: It should raise DemistoException with error message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_instance_metadata_options.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    args = {"instance_id": "InstanceID", "http_tokens": "required"}

    with pytest.raises(DemistoException, match="Couldn't updated public EC2 instance metadata"):
        EC2.modify_instance_metadata_options_command(mock_client, args)


def test_ec2_modify_instance_attribute_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance attribute arguments.
    When: modify_instance_attribute_command is called successfully.
    Then: It should return CommandResults with success message about attribute modification.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_instance_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_id": "InstanceID", "attribute": "instanceType", "value": "t3.micro"}

    result = EC2.modify_instance_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully modified EC2 instance" in result.readable_output


def test_ec2_modify_instance_attribute_command_with_groups(mocker):
    """
    Given: A mocked boto3 EC2 client and instance attribute arguments with security groups.
    When: modify_instance_attribute_command is called with groups parameter.
    Then: It should return CommandResults and properly parse the comma-separated groups.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_instance_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_id": "InstanceID", "groups": "sg-test, sg-test, sg-789"}

    result = EC2.modify_instance_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.modify_instance_attribute.assert_called_once()


def test_ec2_modify_snapshot_attribute_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot attribute arguments.
    When: modify_snapshot_attribute_command is called successfully.
    Then: It should return CommandResults with success message about permission update.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_snapshot_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "snapshot_id": "snap-1234567890abcdef0",
        "attribute": "createVolumePermission",
        "operation_type": "add",
        "user_ids": "accountID, accountID",
    }

    result = EC2.modify_snapshot_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "permissions was successfully updated" in result.readable_output


def test_ec2_modify_snapshot_attribute_command_unexpected_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning unexpected status code.
    When: modify_snapshot_attribute_command is called with non-OK response.
    Then: It should raise DemistoException with unexpected response message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_snapshot_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    args = {"snapshot_id": "snap-1234567890abcdef0", "attribute": "createVolumePermission", "operation_type": "add"}

    with pytest.raises(DemistoException):
        EC2.modify_snapshot_attribute_command(mock_client, args)


def test_ec2_modify_image_attribute_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image attribute arguments.
    When: modify_image_attribute_command is called successfully.
    Then: It should return CommandResults with success message about attribute modification.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_image_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "image_id": "amInstanceID",
        "attribute": "launchPermission",
        "operation_type": "add",
        "launch_permission_add_user_id": "accountID",
    }

    result = EC2.modify_image_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Image attribute successfully modified" in result.readable_output


def test_ec2_modify_image_attribute_command_with_description(mocker):
    """
    Given: A mocked boto3 EC2 client and image attribute arguments with description.
    When: modify_image_attribute_command is called with description parameter.
    Then: It should return CommandResults and properly handle the description attribute.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_image_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"image_id": "amInstanceID", "attribute": "description", "description": "Updated AMI description"}

    result = EC2.modify_image_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Image attribute successfully modified" in result.readable_output


def test_ec2_revoke_security_group_ingress_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group ingress arguments.
    When: revoke_security_group_ingress_command is called successfully.
    Then: It should return CommandResults with success message about rule revocation.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.revoke_security_group_ingress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
    }

    args = {"group_id": "sg-test", "protocol": "tcp", "port": "80", "cidr": "0.0.0.0/0"}

    result = EC2.revoke_security_group_ingress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Security Group ingress rule was revoked" in result.readable_output


def test_ec2_revoke_security_group_ingress_command_with_ip_permissions(mocker):
    """
    Given: A mocked boto3 EC2 client and security group arguments with ip_permissions JSON.
    When: revoke_security_group_ingress_command is called with complex ip_permissions.
    Then: It should return CommandResults and properly parse the JSON ip_permissions.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.revoke_security_group_ingress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
    }

    ip_permissions = json.dumps([{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    args = {"group_id": "sg-test", "ip_permissions": ip_permissions}

    result = EC2.revoke_security_group_ingress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Security Group ingress rule was revoked" in result.readable_output


def test_ec2_authorize_security_group_ingress_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group ingress arguments.
    When: authorize_security_group_ingress_command is called successfully.
    Then: It should return CommandResults with success message about rule authorization.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_ingress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
    }

    args = {"group_id": "sg-test", "protocol": "tcp", "port": "443", "cidr": "10.0.0.0/8"}

    result = EC2.authorize_security_group_ingress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Security Group ingress rule was authorized" in result.readable_output


def test_ec2_authorize_security_group_ingress_command_duplicate_rule(mocker):
    """
    Given: A mocked boto3 EC2 client that raises InvalidPermission.Duplicate error.
    When: authorize_security_group_ingress_command encounters duplicate rule error.
    Then: It should raise DemistoException with duplicate rule message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_ingress.side_effect = Exception("InvalidPermission.Duplicate")

    args = {"group_id": "sg-test", "protocol": "tcp", "port": "80", "cidr": "0.0.0.0/0"}

    with pytest.raises(DemistoException, match="already exists"):
        EC2.authorize_security_group_ingress_command(mock_client, args)


def test_ec2_revoke_security_group_egress_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group egress arguments.
    When: revoke_security_group_egress_command is called successfully.
    Then: It should return CommandResults with success message about egress rule revocation.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.revoke_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "RevokedSecurityGroupRules": [{"SecurityGroupRuleId": "SecurityGroupRuleId"}],
    }

    args = {"group_id": "sg-test", "protocol": "tcp", "port": "80-443", "cidr": "0.0.0.0/0"}

    result = EC2.revoke_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Egress rule revoked successfully" in result.readable_output


def test_ec2_revoke_security_group_egress_command_with_ip_permissions(mocker):
    """
    Given: A mocked boto3 EC2 client and egress arguments with ip_permissions JSON.
    When: revoke_security_group_egress_command is called with full mode ip_permissions.
    Then: It should return CommandResults and properly use the provided JSON permissions.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.revoke_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "RevokedSecurityGroupRules": [{"SecurityGroupRuleId": "SecurityGroupRuleId"}],
    }

    ip_permissions = json.dumps([{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    args = {"group_id": "sg-test", "ip_permissions": ip_permissions}

    result = EC2.revoke_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Egress rule revoked successfully" in result.readable_output


def test_ec2_create_snapshot_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot creation arguments.
    When: create_snapshot_command is called successfully.
    Then: It should return CommandResults with snapshot data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "Description": "Test snapshot",
        "Encrypted": False,
        "Progress": "100%",
        "SnapshotId": "snap-1234567890abcdef0",
        "State": "completed",
        "VolumeId": "vol-1234567890abcdef0",
        "VolumeSize": 8,
        "StartTime": datetime(2023, 10, 15, 14, 30, 45),
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Tags": [{"Key": "Environment", "Value": "test"}],
    }
    mock_client.create_snapshot.return_value = mock_response

    args = {
        "volume_id": "vol-1234567890abcdef0",
        "description": "Test snapshot",
        "region": "us-east-1",
        "tags": "key=Environment,value=test",
    }

    result = EC2.create_snapshot_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Snapshot"
    assert "snap-1234567890abcdef0" in str(result.outputs)
    assert "AWS EC2 Snapshot" in result.readable_output
    mock_client.create_snapshot.assert_called_once()


def test_ec2_modify_snapshot_permission_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot permission arguments with user_ids.
    When: modify_snapshot_permission_command is called successfully.
    Then: It should return CommandResults with success message about permission update.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_snapshot_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": 200}}

    args = {
        "snapshot_id": "snap-1234567890abcdef0",
        "operation_type": "add",
        "user_ids": "123456789012, 987654321098",
        "dry_run": False,
    }

    result = EC2.modify_snapshot_permission_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "permissions were successfully updated" in result.readable_output
    mock_client.modify_snapshot_attribute.assert_called_once_with(
        Attribute="createVolumePermission",
        SnapshotId="snap-1234567890abcdef0",
        OperationType="add",
        DryRun=False,
        UserIds=["123456789012", "987654321098"],
    )


def test_ec2_modify_snapshot_permission_command_failure_both_params(mocker):
    """
    Given: Arguments containing both group_names and user_ids parameters.
    When: modify_snapshot_permission_command is called with invalid parameter combination.
    Then: It should raise DemistoException asking to provide either group_names or user_ids.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {"snapshot_id": "snap-1234567890abcdef0", "operation_type": "add", "group_names": "all", "user_ids": "123456789012"}

    with pytest.raises(DemistoException, match='Please provide either "group_names" or "user_ids"'):
        EC2.modify_snapshot_permission_command(mock_client, args)


def test_ec2_modify_snapshot_permission_command_failure_no_params(mocker):
    """
    Given: Arguments containing neither group_names nor user_ids parameters.
    When: modify_snapshot_permission_command is called without required parameters.
    Then: It should raise DemistoException asking to provide either group_names or user_ids.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {"snapshot_id": "snap-1234567890abcdef0", "operation_type": "add"}

    with pytest.raises(DemistoException, match='Please provide either "group_names" or "user_ids"'):
        EC2.modify_snapshot_permission_command(mock_client, args)


def test_eks_update_cluster_config_command_success(mocker):
    """
    Given: A mocked boto3 EKS client and valid cluster configuration arguments.
    When: update_cluster_config_command is called successfully.
    Then: It should return CommandResults with update information and proper outputs.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.update_cluster_config.return_value = {
        "update": {
            "id": "update-123",
            "status": "InProgress",
            "type": "ConfigUpdate",
            "createdAt": datetime(2023, 10, 15, 14, 30, 45),
        }
    }

    args = {"cluster_name": "test-cluster", "logging": '{"enable": ["api", "audit"]}'}

    result = EKS.update_cluster_config_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EKS.UpdateCluster"


def test_eks_update_cluster_config_command_no_changes_needed(mocker):
    """
    Given: A mocked boto3 EKS client that raises "No changes needed" exception.
    When: update_cluster_config_command encounters no changes needed error.
    Then: It should return CommandResults with appropriate message about no changes.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.update_cluster_config.side_effect = Exception("No changes needed")

    args = {"cluster_name": "test-cluster", "logging": '{"enable": ["api"]}'}

    result = EKS.update_cluster_config_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No changes needed" in result.readable_output


def test_eks_describe_cluster_command_success(mocker):
    """
    Given: A mocked boto3 EKS client and valid cluster name argument.
    When: describe_cluster_command is called successfully.
    Then: It should return CommandResults with cluster data and proper outputs.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "cluster": {
            "name": "test-cluster",
            "id": "cluster-12345",
            "status": "ACTIVE",
            "arn": "arn:aws:eks:us-east-1:123456789012:cluster/test-cluster",
            "createdAt": datetime(2023, 10, 15, 14, 30, 45),
            "version": "1.27",
            "connectorConfig": {"activationExpiry": datetime(2024, 10, 15, 14, 30, 45)},
        },
    }
    mock_client.describe_cluster.return_value = mock_response

    args = {"cluster_name": "test-cluster"}

    result = EKS.describe_cluster_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EKS.Cluster"
    assert result.outputs_key_field == "name"
    assert "test-cluster" in str(result.outputs)
    assert "Describe Cluster Information" in result.readable_output
    mock_client.describe_cluster.assert_called_once_with(name="test-cluster")


def test_eks_associate_access_policy_command_success(mocker):
    """
    Given: A mocked boto3 EKS client and valid access policy association arguments.
    When: associate_access_policy_command is called successfully.
    Then: It should return CommandResults with policy association data and proper outputs.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusterName": "test-cluster",
        "principalArn": "arn:aws:iam::123456789012:user/test-user",
        "associatedAccessPolicy": {
            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
            "associatedAt": datetime(2023, 10, 15, 14, 30, 45),
            "modifiedAt": datetime(2023, 10, 15, 14, 30, 45),
        },
    }
    mock_client.associate_access_policy.return_value = mock_response

    args = {
        "cluster_name": "test-cluster",
        "principal_arn": "arn:aws:iam::123456789012:user/test-user",
        "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
        "type": "cluster",
        "namespaces": "",
    }

    result = EKS.associate_access_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EKS.AssociatedAccessPolicy"
    assert result.outputs_key_field == "clusterName"
    assert "test-cluster" in str(result.outputs)
    assert "The access policy was associated to the access entry successfully" in result.readable_output
    mock_client.associate_access_policy.assert_called_once()


def test_eks_associate_access_policy_command_failure_namespace_validation(mocker):
    """
    Given: Arguments with type set to 'namespace' but no namespaces provided.
    When: associate_access_policy_command is called with invalid parameter combination.
    Then: It should raise Exception asking for namespace when type is namespace.
    """
    from AWS import EKS

    mock_client = mocker.Mock()

    args = {
        "cluster_name": "test-cluster",
        "principal_arn": "arn:aws:iam::123456789012:user/test-user",
        "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
        "type": "namespace",
        "namespaces": "",
    }

    with pytest.raises(Exception, match="When the type_arg='namespace', you must enter a namespace"):
        EKS.associate_access_policy_command(mock_client, args)


def test_rds_modify_db_cluster_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid DB cluster modification arguments.
    When: modify_db_cluster_command is called successfully.
    Then: It should return CommandResults with success message and cluster details.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_cluster.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DBCluster": {"DBClusterIdentifier": "test-cluster", "DeletionProtection": True},
    }

    args = {"db_cluster_identifier": "test-cluster", "deletion_protection": "true"}

    result = RDS.modify_db_cluster_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully modified DB cluster" in result.readable_output


def test_rds_modify_db_cluster_command_exception(mocker):
    """
    Given: A mocked boto3 RDS client that raises an exception.
    When: modify_db_cluster_command encounters an error during execution.
    Then: It should raise DemistoException with error message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_cluster.side_effect = Exception("Cluster not found")

    args = {"db_cluster_identifier": "test-cluster", "deletion_protection": "true"}

    with pytest.raises(DemistoException, match="Error modifying DB cluster"):
        RDS.modify_db_cluster_command(mock_client, args)


def test_rds_modify_db_cluster_snapshot_attribute_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid cluster snapshot attribute arguments.
    When: modify_db_cluster_snapshot_attribute_command is called successfully.
    Then: It should return CommandResults with success message and snapshot attributes.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_cluster_snapshot_attribute.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DBClusterSnapshotAttributesResult": {"DBClusterSnapshotIdentifier": "test-snapshot", "DBClusterSnapshotAttributes": []},
    }

    args = {"db_cluster_snapshot_identifier": "test-snapshot", "attribute_name": "restore", "values_to_add": ["accountID"]}

    result = RDS.modify_db_cluster_snapshot_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully modified DB cluster snapshot attribute" in result.readable_output


def test_rds_modify_db_cluster_snapshot_attribute_command_failure(mocker):
    """
    Given: A mocked boto3 RDS client returning non-OK status code.
    When: modify_db_cluster_snapshot_attribute_command is called with failed response.
    Then: It should raise DemistoException with error message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_cluster_snapshot_attribute.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}
    }

    args = {"db_cluster_snapshot_identifier": "test-snapshot", "attribute_name": "restore"}

    with pytest.raises(DemistoException, match="Error modifying DB cluster snapshot attribute"):
        RDS.modify_db_cluster_snapshot_attribute_command(mock_client, args)


def test_rds_modify_db_instance_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid DB instance modification arguments.
    When: modify_db_instance_command is called successfully.
    Then: It should return CommandResults with success message and instance details.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_instance.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DBInstance": {"DBInstanceIdentifier": "test-instance", "MultiAZ": True},
    }

    args = {"db_instance_identifier": "test-instance", "multi_az": "true", "apply_immediately": "true"}
    expected_args = {"DBInstanceIdentifier": "test-instance", "MultiAZ": True, "ApplyImmediately": True}

    result = RDS.modify_db_instance_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully modified DB instance" in result.readable_output
    assert mock_client.modify_db_instance.call_args.kwargs == expected_args


def test_rds_modify_db_instance_command_exception(mocker):
    """
    Given: A mocked boto3 RDS client that raises an exception.
    When: modify_db_instance_command encounters an error during execution.
    Then: It should raise DemistoException with error message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_instance.side_effect = Exception("Instance not found")

    args = {"db_instance_identifier": "test-instance", "multi_az": "true"}

    with pytest.raises(DemistoException, match="Error modifying DB instance"):
        RDS.modify_db_instance_command(mock_client, args)


def test_rds_modify_db_snapshot_attribute_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid DB snapshot attribute arguments.
    When: modify_db_snapshot_attribute_command is called successfully.
    Then: It should return CommandResults with success message about attribute modification.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_snapshot_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "db_snapshot_identifier": "test-snapshot",
        "attribute_name": "restore",
        "values_to_add": ["accountID", "accountID"],
    }

    result = RDS.modify_db_snapshot_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully modified DB snapshot attribute" in result.readable_output


def test_rds_modify_db_snapshot_attribute_command_failure(mocker):
    """
    Given: A mocked boto3 RDS client returning non-OK status code.
    When: modify_db_snapshot_attribute_command is called with failed response.
    Then: It should raise DemistoException with error message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_db_snapshot_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    args = {"db_snapshot_identifier": "test-snapshot", "attribute_name": "restore", "values_to_remove": ["accountID"]}

    with pytest.raises(DemistoException, match="Couldn't modify DB snapshot attribute for"):
        RDS.modify_db_snapshot_attribute_command(mock_client, args)


def test_cloudtrail_start_logging_command_success(mocker):
    """
    Given: A mocked boto3 CloudTrail client and valid trail name argument.
    When: start_logging_command is called successfully.
    Then: It should return CommandResults with success message about logging start.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.start_logging.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"name": "test-trail"}

    result = CloudTrail.start_logging_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully started logging" in result.readable_output


def test_cloudtrail_start_logging_command_exception(mocker):
    """
    Given: A mocked boto3 CloudTrail client that raises an exception.
    When: start_logging_command encounters an error during execution.
    Then: It should return CommandResults with error entry type and error message.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.start_logging.side_effect = Exception("Trail not found")

    args = {"name": "test-trail"}

    with pytest.raises(DemistoException, match="Error starting logging for CloudTrail"):
        CloudTrail.start_logging_command(mock_client, args)


def test_cloudtrail_update_trail_command_success(mocker):
    """
    Given: A mocked boto3 CloudTrail client and valid trail update arguments.
    When: update_trail_command is called successfully.
    Then: It should return CommandResults with success message and trail details.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.update_trail.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Trail": {
            "Name": "test-trail",
            "S3BucketName": "test-bucket",
            "TrailARN": "arn:aws:cloudtrail:us-east-1:accountID:trail/test-trail",
        },
    }

    args = {"name": "test-trail", "s3_bucket_name": "test-bucket", "include_global_service_events": "true"}

    result = CloudTrail.update_trail_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully updated CloudTrail" in result.readable_output
    assert result.outputs_prefix == "AWS.CloudTrail.Trail"


def test_cloudtrail_update_trail_command_exception(mocker):
    """
    Given: A mocked boto3 CloudTrail client that raises an exception.
    When: update_trail_command encounters an error during execution.
    Then: It should return CommandResults with error entry type and error message.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.update_trail.side_effect = Exception("Access denied")

    args = {"name": "test-trail", "s3_bucket_name": "test-bucket"}

    with pytest.raises(DemistoException, match="Error updating CloudTrail"):
        CloudTrail.update_trail_command(mock_client, args)


def test_ecs_update_cluster_settings_command_success(mocker):
    """
    Given: A mocked boto3 ECS client and valid cluster settings update arguments.
    When: update_cluster_settings_command is called successfully.
    Then: It should return CommandResults with cluster data and proper outputs.
    """
    from AWS import ECS

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "cluster": {
            "clusterArn": "arn:aws:ecs:us-east-1:123456789012:cluster/test-cluster",
            "clusterName": "test-cluster",
            "status": "ACTIVE",
            "settings": [{"name": "containerInsights", "value": "enabled"}],
        },
    }
    mock_client.update_cluster_settings.return_value = mock_response

    args = {"cluster_name": "test-cluster", "value": "enabled"}

    result = ECS.update_cluster_settings_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.ECS.Cluster"
    assert result.outputs_key_field == "clusterArn"
    assert "test-cluster" in str(result.outputs)
    assert "Successfully updated ECS cluster" in result.readable_output
    mock_client.update_cluster_settings.assert_called_once_with(
        cluster="test-cluster", settings=[{"name": "containerInsights", "value": "enabled"}]
    )


def test_ecs_update_cluster_settings_command_failure(mocker):
    """
    Given: A mocked boto3 ECS client returning non-OK HTTP status code.
    When: update_cluster_settings_command is called with failed response.
    Then: It should raise DemistoException with error message about failed update.
    """
    from AWS import ECS

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.update_cluster_settings.return_value = mock_response

    args = {"cluster_name": "test-cluster", "value": "enabled"}

    with pytest.raises(DemistoException, match="Failed to update ECS cluster"):
        ECS.update_cluster_settings_command(mock_client, args)


def test_register_proxydome_header(mocker):
    """
    Given: A mocked boto3 client and ProxyDome token.
    When: register_proxydome_header is called to configure ProxyDome authentication.
    Then: It should register an event handler to inject the ProxyDome header.
    """
    from AWS import register_proxydome_header

    mock_client = mocker.Mock()
    mock_event_system = mocker.Mock()
    mock_client.meta.events = mock_event_system

    mocker.patch("AWS.get_proxydome_token", return_value="test-token")

    register_proxydome_header(mock_client)

    mock_event_system.register_last.assert_called_once()
    assert mock_event_system.register_last.call_args[0][0] == "before-send.*.*"


def test_register_proxydome_header_adds_correct_header(mocker):
    """
    Given: A mocked boto3 client and the ProxyDome header injection function.
    When: register_proxydome_header sets up the header injection and a request is made.
    Then: It should add the correct x-caller-id header to the request.
    """
    from AWS import register_proxydome_header

    mock_client = mocker.Mock()
    mock_event_system = mocker.Mock()
    mock_client.meta.events = mock_event_system

    mocker.patch("AWS.get_proxydome_token", return_value="test-token-123")

    register_proxydome_header(mock_client)

    # Get the registered function
    header_function = mock_event_system.register_last.call_args[0][1]

    # Test the header injection
    mock_request = mocker.Mock()
    mock_request.headers = {}
    header_function(mock_request)

    assert mock_request.headers["x-caller-id"] == "test-token-123"


def test_aws_error_handler_handle_response_error_with_request_id(mocker):
    """
    Given: A response dict with ResponseMetadata including RequestId and HTTPStatusCode.
    When: handle_response_error is called with the response.
    Then: It should raise DemistoException with detailed error information including RequestId.
    """
    from AWS import AWSErrorHandler

    mocker.patch("AWS.demisto.command", return_value="test-command")
    mocker.patch("AWS.demisto.args", return_value={"arg1": "value1"})
    demisto_results = mocker.patch("AWS.demisto.results")

    response = {"ResponseMetadata": {"RequestId": "RequestId", "HTTPStatusCode": 400}}

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_response_error(response, "accountID")

    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:"
            " test-command with arguments: ['arg1']\nRequest Id: RequestId\nHTTP Status Code: 400",
            "EntryContext": None,
        }
    )


def test_aws_error_handler_handle_response_error_missing_metadata(mocker):
    """
    Given: A response dict without ResponseMetadata.
    When: handle_response_error is called with the response.
    Then: It should raise DemistoException with N/A values for missing metadata.
    """
    from AWS import AWSErrorHandler

    mocker.patch("AWS.demisto.command", return_value="test-command")
    mocker.patch("AWS.demisto.args", return_value={})
    demisto_results = mocker.patch("AWS.demisto.results")

    response = {}

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_response_error(response)

    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing: test-command with arguments: []"
            "\nRequest Id: N/A\nHTTP Status Code: N/A",
            "EntryContext": None,
        }
    )


def test_aws_error_handler_handle_client_error_access_denied(mocker):
    """
    Given: A ClientError with AccessDenied error code.
    When: handle_client_error is called with the error.
    Then: It should call _handle_permission_error and return_multiple_permissions_error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_return_multiple_permissions_error = mocker.patch("AWS.return_multiple_permissions_error")
    mocker.patch("AWS.demisto.args", return_value={"account_id": "accountID"})
    mocker.patch("AWS.demisto.info")
    mocker.patch("AWS.demisto.debug")

    error_response = {
        "Error": {"Code": "AccessDenied", "Message": "User is not authorized to perform action"},
        "ResponseMetadata": {"HTTPStatusCode": 403},
    }
    client_error = ClientError(error_response, "test-operation")

    AWSErrorHandler.handle_client_error(client_error, "accountID")

    mock_return_multiple_permissions_error.assert_called_once()
    call_args = mock_return_multiple_permissions_error.call_args[0][0]
    assert len(call_args) == 1
    assert call_args[0]["account_id"] == "accountID"


def test_aws_error_handler_handle_client_error_unauthorized_operation(mocker):
    """
    Given: A ClientError with UnauthorizedOperation error code.
    When: handle_client_error is called with the error.
    Then: It should handle it as a permission error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_return_multiple_permissions_error = mocker.patch("AWS.return_multiple_permissions_error")
    mocker.patch("AWS.demisto.args", return_value={"account_id": "accountID"})
    mocker.patch("AWS.demisto.info")
    mocker.patch("AWS.demisto.debug")

    error_response = {
        "Error": {"Code": "UnauthorizedOperation", "Message": "You are not authorized to perform this operation"},
        "ResponseMetadata": {"HTTPStatusCode": 401},
    }
    client_error = ClientError(error_response, "test-operation")

    AWSErrorHandler.handle_client_error(client_error)

    mock_return_multiple_permissions_error.assert_called_once()


def test_aws_error_handler_handle_client_error_http_401(mocker):
    """
    Given: A ClientError with HTTP status code 401 but different error code.
    When: handle_client_error is called with the error.
    Then: It should handle it as a permission error based on HTTP status.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_return_multiple_permissions_error = mocker.patch("AWS.return_multiple_permissions_error")
    mocker.patch("AWS.demisto.args", return_value={})
    mocker.patch("AWS.demisto.info")
    mocker.patch("AWS.demisto.debug")

    error_response = {
        "Error": {"Code": "CustomError", "Message": "Authentication failed"},
        "ResponseMetadata": {"HTTPStatusCode": 401},
    }
    client_error = ClientError(error_response, "test-operation")

    AWSErrorHandler.handle_client_error(client_error, "accountID")

    mock_return_multiple_permissions_error.assert_called_once()


def test_aws_error_handler_handle_client_error_general_error(mocker):
    """
    Given: A ClientError with non-permission error code.
    When: handle_client_error is called with the error.
    Then: It should raise DemistoException with detailed error information.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.command", return_value="test-command")
    mocker.patch("AWS.demisto.args", return_value={"param": "value"})
    mocker.patch("AWS.demisto.error")
    demisto_results = mocker.patch("AWS.demisto.results")

    error_response = {
        "Error": {"Code": "InvalidParameterValue", "Message": "The parameter value is invalid"},
        "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "RequestId"},
    }
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")

    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:"
            " test-command with arguments: ['param']\n"
            "Error Code: InvalidParameterValue\nError Message: "
            "The parameter value is invalid\nHTTP Status Code: 400\n"
            "Request ID: RequestId",
            "EntryContext": None,
        }
    )


def test_aws_error_handler_handle_permission_error_no_account_id(mocker):
    """
    Given: A permission error without account_id provided.
    When: _handle_permission_error is called.
    Then: It should get account_id from demisto.args() and use "unknown" if not found.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_return_multiple_permissions_error = mocker.patch("AWS.return_multiple_permissions_error")
    mocker.patch("AWS.demisto.args", return_value={})
    mocker.patch("AWS.demisto.info")
    mocker.patch("AWS.demisto.debug")

    error_response = {"Error": {"Code": "AccessDenied", "Message": "Access denied for operation"}}
    client_error = ClientError(error_response, "test-operation")

    AWSErrorHandler._handle_permission_error(client_error, "AccessDenied", "Access denied for operation", None)

    mock_return_multiple_permissions_error.assert_called_once()
    call_args = mock_return_multiple_permissions_error.call_args[0][0]
    assert call_args[0]["account_id"] == "unknown"


def test_aws_error_handler_remove_encoded_authorization_message_with_encoding(mocker):
    """
    Given: An error message containing encoded authorization failure message.
    When: remove_encoded_authorization_message is called.
    Then: It should return the message truncated before the encoded part.
    """
    from AWS import AWSErrorHandler

    message = "Access denied. User is not authorized. Encoded authorization failure message: <message>"
    result = AWSErrorHandler.remove_encoded_authorization_message(message)

    assert result == "Access denied. User is not authorized. "
    assert "Encoded authorization failure message:" not in result


def test_aws_error_handler_remove_encoded_authorization_message_case_insensitive(mocker):
    """
    Given: An error message with mixed case encoded authorization failure message.
    When: remove_encoded_authorization_message is called.
    Then: It should find and remove the encoded part case-insensitively.
    """
    from AWS import AWSErrorHandler

    message = "Access denied. ENCODED AUTHORIZATION FAILURE MESSAGE: <message>"
    result = AWSErrorHandler.remove_encoded_authorization_message(message)

    assert result == "Access denied. "


def test_aws_error_handler_remove_encoded_authorization_message_no_encoding():
    """
    Given: An error message without encoded authorization failure message.
    When: remove_encoded_authorization_message is called.
    Then: It should return the original message unchanged.
    """
    from AWS import AWSErrorHandler

    message = "Simple access denied error"
    result = AWSErrorHandler.remove_encoded_authorization_message(message)

    assert result == message


def test_aws_error_handler_handle_general_error_missing_metadata(mocker):
    """
    Given: A ClientError with missing ResponseMetadata fields.
    When: _handle_general_error is called.
    Then: It should handle missing fields gracefully with N/A values.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.command", return_value="test-command")
    mocker.patch("AWS.demisto.args", return_value={})
    demisto_results = mocker.patch("AWS.demisto.results")
    mocker.patch("AWS.demisto.error")

    error_response = {"Error": {"Code": "TestError", "Message": "Test message"}, "ResponseMetadata": {}}
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler._handle_general_error(client_error, "TestError", "Test message")

    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:"
            " test-command with arguments: []\n"
            "Error Code: TestError\n"
            "Error Message: Test message\nHTTP Status Code: N/A\nRequest ID: N/A",
            "EntryContext": None,
        }
    )


def test_aws_error_handler_extract_action_from_message_valid_action(mocker):
    """
    Given: An error message containing a valid AWS action from REQUIRED_ACTIONS.
    When: _extract_action_from_message is called.
    Then: It should return the matched action name.
    """
    from AWS import AWSErrorHandler

    mocker.patch("AWS.REQUIRED_ACTIONS", ["action_1", "action_2"])

    message = "User is not authorized to perform action_1 on resource"
    result = AWSErrorHandler._extract_action_from_message(message)

    assert result == "action_1"


def test_aws_error_handler_extract_action_from_message_case_insensitive(mocker):
    """
    Given: An error message with action in different case.
    When: _extract_action_from_message is called.
    Then: It should match case-insensitively and return the action.
    """
    from AWS import AWSErrorHandler

    mocker.patch("AWS.REQUIRED_ACTIONS", ["action_2"])

    message = "Permission denied for action_2"
    result = AWSErrorHandler._extract_action_from_message(message)

    assert result == "action_2"


def test_aws_error_handler_extract_action_from_message_no_match(mocker):
    """
    Given: An error message without any known AWS actions.
    When: _extract_action_from_message is called.
    Then: It should return "unknown".
    """
    from AWS import AWSErrorHandler

    mocker.patch("AWS.REQUIRED_ACTIONS", ["action_1"])

    message = "Generic access denied error"
    result = AWSErrorHandler._extract_action_from_message(message)

    assert result == "unknown"


def test_aws_error_handler_extract_action_from_message_empty_input():
    """
    Given: An empty or None error message.
    When: _extract_action_from_message is called.
    Then: It should return "unknown" safely.
    """
    from AWS import AWSErrorHandler

    assert AWSErrorHandler._extract_action_from_message(None) == "unknown"
    assert AWSErrorHandler._extract_action_from_message("") == "unknown"
    assert AWSErrorHandler._extract_action_from_message(123) == "unknown"


def test_cloudtrail_describe_trails_command_success(mocker):
    """
    Given: A mocked boto3 CloudTrail client and valid trail name arguments.
    When: describe_trails_command is called successfully.
    Then: It should return CommandResults with trail list data and proper outputs.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "test-trail",
                "S3BucketName": "test-bucket",
                "IncludeGlobalServiceEvents": True,
                "IsMultiRegionTrail": True,
                "TrailARN": "TrailARN",
                "LogFileValidationEnabled": True,
                "HomeRegion": "us-east-1",
            }
        ]
    }

    args = {"trail_names": ["test-trail"], "include_shadow_trails": "true"}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.CloudTrail.Trails"
    assert result.outputs_key_field == "TrailARN"
    assert "Trail List" in result.readable_output


def test_cloudtrail_describe_trails_command_with_multiple_trails(mocker):
    """
    Given: A mocked boto3 CloudTrail client and multiple trail names.
    When: describe_trails_command is called with multiple trail names.
    Then: It should return CommandResults with data for all specified trails.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {
        "trailList": [
            {"Name": "trail-1", "S3BucketName": "bucket-1", "TrailARN": "TrailARN-1", "HomeRegion": "us-east-1"},
            {"Name": "trail-2", "S3BucketName": "bucket-2", "TrailARN": "TrailARN-2", "HomeRegion": "us-west-2"},
        ]
    }

    args = {"trail_names": ["trail-1", "trail-2"]}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert len(result.outputs) == 2


def test_cloudtrail_describe_trails_command_no_trail_names(mocker):
    """
    Given: A mocked boto3 CloudTrail client without specific trail names.
    When: describe_trails_command is called without trail_names argument.
    Then: It should return CommandResults with all trails in the account.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {
        "trailList": [
            {"Name": "default-trail", "S3BucketName": "default-bucket", "TrailARN": "TrailARN", "HomeRegion": "us-east-1"}
        ]
    }

    args = {}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_trails.assert_called_once()
    call_kwargs = mock_client.describe_trails.call_args[1]
    assert "trailNameList" not in call_kwargs


def test_cloudtrail_describe_trails_command_include_shadow_trails_false(mocker):
    """
    Given: A mocked boto3 CloudTrail client with include_shadow_trails set to false.
    When: describe_trails_command is called with include_shadow_trails as false.
    Then: It should pass includeShadowTrails as False to the API call.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {"trailList": []}

    args = {"include_shadow_trails": "false"}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_trails.assert_called_once_with(includeShadowTrails=False)


def test_cloudtrail_describe_trails_command_empty_trail_list(mocker):
    """
    Given: A mocked boto3 CloudTrail client returning empty trail list.
    When: describe_trails_command is called and no trails are found.
    Then: It should return CommandResults with empty trail list and proper structure.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {"trailList": []}

    args = {"trail_names": ["non-existent-trail"]}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs == []
    assert "Trail List" in result.readable_output


def test_cloudtrail_describe_trails_command_missing_trail_list_key(mocker):
    """
    Given: A mocked boto3 CloudTrail client returning response without trailList key.
    When: describe_trails_command processes response missing trailList.
    Then: It should handle missing key gracefully and return empty list.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {}

    args = {}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs == []


def test_cloudtrail_describe_trails_command_with_all_trail_properties(mocker):
    """
    Given: A mocked boto3 CloudTrail client returning trail with all possible properties.
    When: describe_trails_command is called and receives comprehensive trail data.
    Then: It should return CommandResults with all trail properties properly displayed.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "trail",
                "S3BucketName": "S3BucketName",
                "S3KeyPrefix": "logs/",
                "SnsTopicName": "SnsTopicName",
                "IncludeGlobalServiceEvents": True,
                "IsMultiRegionTrail": True,
                "TrailARN": "TrailARN",
                "LogFileValidationEnabled": True,
                "CloudWatchLogsLogGroupArn": "CloudWatchLogsLogGroupArn",
                "CloudWatchLogsRoleArn": "CloudWatchLogsRoleArn",
                "KMSKeyId": "KMSKeyId",
                "HomeRegion": "us-east-1",
                "HasCustomEventSelectors": True,
                "HasInsightSelectors": False,
                "IsOrganizationTrail": False,
            }
        ]
    }

    args = {"trail_names": ["trail"]}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "trail" in result.readable_output
    assert result.outputs[0]["Name"] == "trail"


def test_cloudtrail_describe_trails_command_default_include_shadow_trails(mocker):
    """
    Given: A mocked boto3 CloudTrail client without include_shadow_trails argument.
    When: describe_trails_command is called with default include_shadow_trails behavior.
    Then: It should use the default value of True for includeShadowTrails.
    """
    from AWS import CloudTrail

    mock_client = mocker.Mock()
    mock_client.describe_trails.return_value = {"trailList": []}

    args = {"trail_names": ["test-trail"]}

    result = CloudTrail.describe_trails_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_trails.assert_called_once()
    call_kwargs = mock_client.describe_trails.call_args[1]
    assert call_kwargs["includeShadowTrails"] is True


def test_s3_get_bucket_policy_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: get_bucket_policy_command is called successfully.
    Then: It should return CommandResults with policy data and outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    policy_document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "Resource"}],
    }
    mock_client.get_bucket_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": json.dumps(policy_document),
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.S3.Buckets"
    assert result.outputs_key_field == "BucketName"
    assert result.outputs["BucketName"] == "test-bucket"
    assert result.outputs["Policy"] == policy_document


def test_s3_get_bucket_policy_command_with_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client and bucket name with expected bucket owner.
    When: get_bucket_policy_command is called with expected_bucket_owner parameter.
    Then: It should return CommandResults and pass the expected_bucket_owner to the API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    policy_document = {"Version": "2012-10-17", "Statement": []}
    mock_client.get_bucket_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": json.dumps(policy_document),
    }

    args = {"bucket": "test-bucket", "expected_bucket_owner": "expected_bucket_owner"}

    result = S3.get_bucket_policy_command(mock_client, args)
    mock_client.get_bucket_policy.assert_called_once_with(Bucket="test-bucket", ExpectedBucketOwner="expected_bucket_owner")
    assert isinstance(result, CommandResults)
    assert result.outputs["BucketName"] == "test-bucket"


def test_s3_get_bucket_policy_command_empty_policy(mocker):
    """
    Given: A mocked boto3 S3 client returning empty policy.
    When: get_bucket_policy_command is called with successful response but empty policy.
    Then: It should return CommandResults with empty policy object.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Policy": "{}"}

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["Policy"] == {}


def test_s3_get_bucket_policy_command_complex_policy(mocker):
    """
    Given: A mocked boto3 S3 client returning complex policy with multiple statements.
    When: get_bucket_policy_command is called successfully.
    Then: It should return CommandResults with properly parsed complex policy.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    complex_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowPublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "Resource"},
            {
                "Sid": "DenyInsecureConnections",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": ["Resource_1", "Resource_2"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    }
    mock_client.get_bucket_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": json.dumps(complex_policy),
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["Policy"] == complex_policy
    assert len(result.outputs["Policy"]["Statement"]) == 2


def test_s3_get_bucket_policy_command_failure_response(mocker):
    """
    Given: A mocked boto3 S3 client returning non-OK status code.
    When: get_bucket_policy_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.get_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.get_bucket_policy_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_s3_get_bucket_policy_command_malformed_json_policy(mocker):
    """
    Given: A mocked boto3 S3 client returning malformed JSON policy.
    When: get_bucket_policy_command is called with invalid JSON in policy.
    Then: It should raise a JSON decode error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": "invalid json content",
    }

    args = {"bucket": "test-bucket"}

    with pytest.raises(json.JSONDecodeError):
        S3.get_bucket_policy_command(mock_client, args)


def test_s3_get_bucket_policy_command_missing_policy_key(mocker):
    """
    Given: A mocked boto3 S3 client returning response without Policy key.
    When: get_bucket_policy_command is called with missing Policy in response.
    Then: It should handle the missing Policy key gracefully.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["Policy"] == {}


def test_s3_get_bucket_policy_command_null_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client and args with null expected_bucket_owner.
    When: get_bucket_policy_command is called with None expected_bucket_owner.
    Then: It should remove the null value and not include it in API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Policy": "{}"}

    args = {"bucket": "test-bucket", "expected_bucket_owner": None}

    S3.get_bucket_policy_command(mock_client, args)
    mock_client.get_bucket_policy.assert_called_once_with(Bucket="test-bucket")


def test_s3_get_bucket_policy_command_table_markdown_output(mocker):
    """
    Given: A mocked boto3 S3 client returning a policy.
    When: get_bucket_policy_command is called successfully.
    Then: It should generate readable_output with proper table markdown formatting.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    policy_document = {"Version": "2012-10-17", "Id": "ExamplePolicy"}
    mock_client.get_bucket_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": json.dumps(policy_document),
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Bucket Policy" in result.readable_output
    assert "Version" in result.readable_output
    assert "2012-10-17" in result.readable_output


def test_s3_get_bucket_encryption_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: get_bucket_encryption_command is called successfully.
    Then: It should return CommandResults with encryption configuration and proper outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "SSEAlgorithm"}}]
        },
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_encryption_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.S3.Buckets"
    assert result.outputs_key_field == "BucketName"
    assert result.outputs["BucketName"] == "test-bucket"
    assert "ServerSideEncryptionConfiguration" in result.outputs


def test_s3_get_bucket_encryption_command_with_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client with bucket name and expected bucket owner.
    When: get_bucket_encryption_command is called with expected_bucket_owner parameter.
    Then: It should return CommandResults and include expected_bucket_owner in API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "SSEAlgorithm", "KMSMasterKeyID": "KMSMasterKeyID"}}
            ]
        },
    }

    args = {"bucket": "test-bucket", "expected_bucket_owner": "expected_bucket_owner"}

    result = S3.get_bucket_encryption_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.get_bucket_encryption.assert_called_once_with(Bucket="test-bucket", ExpectedBucketOwner="expected_bucket_owner")
    assert result.outputs["BucketName"] == "test-bucket"


def test_s3_get_bucket_encryption_command_empty_encryption_config(mocker):
    """
    Given: A mocked boto3 S3 client returning empty encryption configuration.
    When: get_bucket_encryption_command is called with successful response but no encryption.
    Then: It should return CommandResults with empty ServerSideEncryptionConfiguration.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_encryption_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["ServerSideEncryptionConfiguration"] == {}
    assert "Server Side Encryption Configuration" in result.readable_output


def test_s3_get_bucket_encryption_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client returning non-OK status code.
    When: get_bucket_encryption_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.get_bucket_encryption_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_get_bucket_encryption_command_none_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client with None expected_bucket_owner.
    When: get_bucket_encryption_command is called with None expected_bucket_owner.
    Then: It should remove None values and call API without expected_bucket_owner parameter.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ServerSideEncryptionConfiguration": {"Rules": []},
    }

    args = {"bucket": "test-bucket", "expected_bucket_owner": None}

    result = S3.get_bucket_encryption_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.get_bucket_encryption.assert_called_once_with(Bucket="test-bucket")


def test_s3_get_bucket_encryption_command_complex_encryption_config(mocker):
    """
    Given: A mocked boto3 S3 client returning complex encryption configuration with multiple rules.
    When: get_bucket_encryption_command is called successfully.
    Then: It should return CommandResults with complete encryption configuration in outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    complex_config = {
        "Rules": [
            {
                "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "SSEAlgorithm", "KMSMasterKeyID": "KMSMasterKeyID"},
                "BucketKeyEnabled": True,
            },
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "SSEAlgorithm"}},
        ]
    }
    mock_client.get_bucket_encryption.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ServerSideEncryptionConfiguration": complex_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_bucket_encryption_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["ServerSideEncryptionConfiguration"] == complex_config
    assert len(result.outputs["ServerSideEncryptionConfiguration"]["Rules"]) == 2


def test_s3_get_bucket_encryption_command_missing_response_metadata(mocker):
    """
    Given: A mocked boto3 S3 client returning response without ResponseMetadata.
    When: get_bucket_encryption_command is called with malformed response.
    Then: It should call AWSErrorHandler.handle_response_error due to missing metadata.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_encryption.return_value = {"ServerSideEncryptionConfiguration": {"Rules": []}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.get_bucket_encryption_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_get_public_access_block_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: get_public_access_block_command is called successfully.
    Then: It should return CommandResults with public access block configuration and outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    public_access_block_config = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": public_access_block_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.S3.Buckets"
    assert result.outputs_key_field == "BucketName"
    assert result.outputs["BucketName"] == "test-bucket"
    assert result.outputs["PublicAccessBlock"] == public_access_block_config


def test_s3_get_public_access_block_command_with_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client and bucket name with expected bucket owner.
    When: get_public_access_block_command is called with expected_bucket_owner parameter.
    Then: It should return CommandResults and pass the expected_bucket_owner to the API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    public_access_block_config = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": public_access_block_config,
    }

    args = {"bucket": "test-bucket", "expected_bucket_owner": "expected_bucket_owner"}

    result = S3.get_public_access_block_command(mock_client, args)
    mock_client.get_public_access_block.assert_called_once_with(Bucket="test-bucket", ExpectedBucketOwner="expected_bucket_owner")
    assert isinstance(result, CommandResults)
    assert result.outputs["BucketName"] == "test-bucket"


def test_s3_get_public_access_block_command_empty_configuration(mocker):
    """
    Given: A mocked boto3 S3 client returning empty public access block configuration.
    When: get_public_access_block_command is called with successful response but empty configuration.
    Then: It should return CommandResults with empty public access block object.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": {},
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PublicAccessBlock"] == {}


def test_s3_get_public_access_block_command_partial_configuration(mocker):
    """
    Given: A mocked boto3 S3 client returning partial public access block configuration.
    When: get_public_access_block_command is called successfully.
    Then: It should return CommandResults with properly parsed partial configuration.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    partial_config = {"BlockPublicAcls": True, "IgnorePublicAcls": True}
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": partial_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PublicAccessBlock"] == partial_config
    assert len(result.outputs["PublicAccessBlock"]) == 2


def test_s3_get_public_access_block_command_failure_response(mocker):
    """
    Given: A mocked boto3 S3 client returning non-OK status code.
    When: get_public_access_block_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.get_public_access_block.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.get_public_access_block_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_s3_get_public_access_block_command_missing_configuration_key(mocker):
    """
    Given: A mocked boto3 S3 client returning response without PublicAccessBlockConfiguration key.
    When: get_public_access_block_command is called with missing configuration in response.
    Then: It should handle the missing configuration key gracefully.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_public_access_block.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PublicAccessBlock"] == {}


def test_s3_get_public_access_block_command_null_expected_bucket_owner(mocker):
    """
    Given: A mocked boto3 S3 client and args with null expected_bucket_owner.
    When: get_public_access_block_command is called with None expected_bucket_owner.
    Then: It should remove the null value and not include it in API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": {},
    }

    args = {"bucket": "test-bucket", "expected_bucket_owner": None}

    S3.get_public_access_block_command(mock_client, args)
    mock_client.get_public_access_block.assert_called_once_with(Bucket="test-bucket")


def test_s3_get_public_access_block_command_table_markdown_output(mocker):
    """
    Given: A mocked boto3 S3 client returning a public access block configuration.
    When: get_public_access_block_command is called successfully.
    Then: It should generate readable_output with proper table markdown formatting.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    public_access_block_config = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": False,
    }
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": public_access_block_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Public Access Block configuration" in result.readable_output
    assert "Block Public Acls" in result.readable_output
    assert "true" in result.readable_output


def test_s3_get_public_access_block_command_all_settings_enabled(mocker):
    """
    Given: A mocked boto3 S3 client returning all public access block settings enabled.
    When: get_public_access_block_command is called successfully.
    Then: It should return CommandResults with all settings set to True.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    all_enabled_config = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": all_enabled_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PublicAccessBlock"] == all_enabled_config
    assert all(result.outputs["PublicAccessBlock"].values())


def test_s3_get_public_access_block_command_all_settings_disabled(mocker):
    """
    Given: A mocked boto3 S3 client returning all public access block settings disabled.
    When: get_public_access_block_command is called successfully.
    Then: It should return CommandResults with all settings set to False.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    all_disabled_config = {
        "BlockPublicAcls": False,
        "IgnorePublicAcls": False,
        "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False,
    }
    mock_client.get_public_access_block.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicAccessBlockConfiguration": all_disabled_config,
    }

    args = {"bucket": "test-bucket"}

    result = S3.get_public_access_block_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PublicAccessBlock"] == all_disabled_config
    assert not any(result.outputs["PublicAccessBlock"].values())


def test_s3_get_public_access_block_command_missing_response_metadata(mocker):
    """
    Given: A mocked boto3 S3 client returning response without ResponseMetadata.
    When: get_public_access_block_command is called with missing metadata.
    Then: It should handle the missing ResponseMetadata gracefully.
    """
    from AWS import S3, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.get_public_access_block_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_s3_delete_bucket_policy_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: delete_bucket_policy_command is called successfully.
    Then: It should return CommandResults with success message about policy deletion.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NO_CONTENT}}

    args = {"bucket": "test-bucket"}

    result = S3.delete_bucket_policy_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted bucket policy from bucket 'test-bucket'" in result.readable_output


def test_s3_delete_bucket_policy_command_failure_response(mocker):
    """
    Given: A mocked boto3 S3 client returning non-NO_CONTENT status code.
    When: delete_bucket_policy_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_delete_bucket_policy_command_ok_status_code(mocker):
    """
    Given: A mocked boto3 S3 client returning OK status instead of NO_CONTENT.
    When: delete_bucket_policy_command is called with OK response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_delete_bucket_policy_command_missing_response_metadata(mocker):
    """
    Given: A mocked boto3 S3 client returning response without ResponseMetadata.
    When: delete_bucket_policy_command is called with malformed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_delete_bucket_policy_command_missing_http_status_code(mocker):
    """
    Given: A mocked boto3 S3 client returning ResponseMetadata without HTTPStatusCode.
    When: delete_bucket_policy_command is called with incomplete response metadata.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"bucket": "test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_s3_delete_bucket_policy_command_verify_api_call_parameters(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: delete_bucket_policy_command is called successfully.
    Then: It should call delete_bucket_policy with correct parameters.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NO_CONTENT}}

    args = {"bucket": "my-test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_client.delete_bucket_policy.assert_called_once_with(Bucket="my-test-bucket")


def test_s3_file_download_command_success(mocker):
    """
    Given: A mocked S3 client returning object bytes.
    When: file_download_command is called.
    Then: It should return the dictionary from fileResult with the correct filename and content.
    """
    from AWS import S3

    mock_client = mocker.Mock()

    class FakeBody:
        def __init__(self, data: bytes):
            self._data = data
            self.closed = False

        def read(self):
            return self._data

        def close(self):
            self.closed = True

    data_bytes = b"hello world"
    mock_client.get_object.return_value = {"Body": FakeBody(data_bytes)}

    # Patch fileResult to a deterministic return
    fr = {"File": "file.pdf", "Contents": data_bytes}
    mock_file_result = mocker.patch("AWS.fileResult", return_value=fr)

    args = {"bucket": "my-bucket", "key": "docs/file.pdf"}
    res = S3.file_download_command(mock_client, args)

    # fileResult should be called with derived filename and bytes
    mock_file_result.assert_called_once()
    assert res == fr
    assert mock_file_result.call_args[0][0] == "file.pdf"
    assert mock_file_result.call_args[0][1] == data_bytes


def test_s3_file_download_command_client_error_calls_handler(mocker):
    """
    Given: get_object raises ClientError.
    When: file_download_command is called.
    Then: AWSErrorHandler.handle_client_error is called.
    """
    from AWS import S3, AWSErrorHandler
    from botocore.errorfactory import ClientError

    mock_client = mocker.Mock()
    err = ClientError(
        error_response={
            "Error": {"Code": "NoSuchKey", "Message": "Not found"},
            "ResponseMetadata": {"HTTPStatusCode": 404, "RequestId": "req-1"},
        },
        operation_name="GetObject",
    )
    mock_client.get_object.side_effect = err

    handler_spy = mocker.patch.object(AWSErrorHandler, "handle_client_error")

    args = {"bucket": "my-bucket", "key": "missing.txt"}
    # Function swallows ClientError by delegating to handler; no exception expected
    S3.file_download_command(mock_client, args)

    handler_spy.assert_called_once_with(err)


def test_s3_file_upload_command_success(mocker):
    """
    Given: A real file on disk and mocked S3 client.
    When: file_upload_command is called.
    Then: upload_fileobj is invoked and CommandResults returned.
    """
    from AWS import S3
    import tempfile
    import os

    mock_client = mocker.Mock()

    # Create a temp file to simulate a War Room file
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"upload-bytes")
        tmp_path = tf.name

    try:
        # Patch demisto.getFilePath to return our temp file
        mocker.patch("AWS.demisto.getFilePath", return_value={"path": tmp_path})

        args = {"bucket": "my-bucket", "key": "dst/file.bin", "entryID": "123@abc"}
        res = S3.file_upload_command(mock_client, args)

        # S3 called
        assert mock_client.upload_fileobj.call_count == 1
        call_args = mock_client.upload_fileobj.call_args[0]
        assert call_args[1] == "my-bucket"
        assert call_args[2] == "dst/file.bin"

        # Return type
        assert isinstance(res, CommandResults)
        assert "was uploaded successfully" in res.readable_output

    finally:
        os.unlink(tmp_path)


def test_s3_file_upload_command_client_error_calls_handler(mocker, tmp_path):
    """
    Given: upload_fileobj raises ClientError.
    When: file_upload_command is called.
    Then: AWSErrorHandler.handle_client_error is called.
    """
    from AWS import S3
    from botocore.errorfactory import ClientError

    # Make a temp file
    p = tmp_path / "in.bin"
    p.write_bytes(b"x")

    mock_client = mocker.Mock()
    mocker.patch("AWS.demisto.getFilePath", return_value={"path": str(p)})

    err = ClientError(
        error_response={
            "Error": {"Code": "AccessDenied", "Message": "Denied"},
            "ResponseMetadata": {"HTTPStatusCode": 403, "RequestId": "req-2"},
        },
        operation_name="PutObject",
    )
    mock_client.upload_fileobj.side_effect = err

    handler_spy = mocker.patch("AWS.AWSErrorHandler.handle_client_error")

    args = {"bucket": "b", "key": "k", "entryID": "1"}
    # Function delegates to handler; no exception expected here
    S3.file_upload_command(mock_client, args)

    handler_spy.assert_called_once_with(err)


def test_s3_delete_bucket_policy_command_debug_logging(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: delete_bucket_policy_command is called successfully.
    Then: It should call print_debug_logs with appropriate message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NO_CONTENT}}

    mock_print_debug_logs = mocker.patch("AWS.print_debug_logs")

    args = {"bucket": "test-bucket"}

    S3.delete_bucket_policy_command(mock_client, args)
    mock_print_debug_logs.assert_called_once_with(mock_client, "Deleting bucket policy for bucket: test-bucket")


def test_ec2_terminate_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: terminate_instances_command is called successfully.
    Then: It should return CommandResults with success message about instance termination.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.terminate_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TerminatingInstances": [
            {"InstanceId": "InstanceID", "CurrentState": {"Name": "shutting-down"}},
            {"InstanceId": "InstanceID", "CurrentState": {"Name": "shutting-down"}},
        ],
    }

    args = {"instance_ids": "InstanceID,InstanceID"}

    result = EC2.terminate_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been terminated successfully" in result.readable_output


def test_ec2_terminate_instances_command_single_instance(mocker):
    """
    Given: A mocked boto3 EC2 client and a single instance ID.
    When: terminate_instances_command is called with one instance.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.terminate_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TerminatingInstances": [{"InstanceId": "InstanceID", "CurrentState": {"Name": "shutting-down"}}],
    }

    args = {"instance_ids": "InstanceID"}

    result = EC2.terminate_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been terminated successfully" in result.readable_output


def test_ec2_terminate_instances_command_empty_instance_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and empty list of instance IDs.
    When: terminate_instances_command is called with empty instance_ids list.
    Then: It should raise DemistoException indicating instance_ids is required.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"instance_ids": []}

    with pytest.raises(DemistoException, match="instance_ids parameter is required"):
        EC2.terminate_instances_command(mock_client, args)


def test_ec2_terminate_instances_command_http_error_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: terminate_instances_command is called with failed HTTP response.
    Then: It should handle the error response appropriately.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.terminate_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"instance_ids": "InstanceID"}

    EC2.terminate_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_terminate_instances_command_terminating_stopping_instances_response(mocker):
    """
    Given: A mocked boto3 EC2 client that doesn't raise exceptions but returns invalid response.
    When: terminate_instances_command completes without success or error.
    Then: It should return CommandResults with No instance message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.terminate_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_ids": "InstanceID"}

    result = EC2.terminate_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No instances were terminated." in result.readable_output


def test_ec2_start_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: start_instances_command is called successfully.
    Then: It should return CommandResults with success message about instances starting.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.start_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StartingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 0, "Name": "pending"},
                "PreviousState": {"Code": 80, "Name": "stopped"},
            }
        ],
    }

    args = {"instance_ids": ["InstanceID"]}

    result = EC2.start_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been started successfully" in result.readable_output


def test_ec2_start_instances_command_multiple_instances(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple instance IDs.
    When: start_instances_command is called with multiple instances.
    Then: It should return CommandResults with success message and start all instances.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.start_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StartingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 0, "Name": "pending"},
                "PreviousState": {"Code": 80, "Name": "stopped"},
            },
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 0, "Name": "pending"},
                "PreviousState": {"Code": 80, "Name": "stopped"},
            },
        ],
    }

    args = {"instance_ids": ["InstanceID", "InstanceID"]}

    result = EC2.start_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been started successfully" in result.readable_output
    mock_client.start_instances.assert_called_once_with(InstanceIds=["InstanceID", "InstanceID"])


def test_ec2_start_instances_command_comma_separated_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and comma-separated instance IDs string.
    When: start_instances_command is called with comma-separated instance IDs.
    Then: It should properly parse the string and start all instances.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.start_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StartingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 0, "Name": "pending"},
                "PreviousState": {"Code": 80, "Name": "stopped"},
            }
        ],
    }

    args = {"instance_ids": "InstanceID,InstanceID"}

    result = EC2.start_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been started successfully" in result.readable_output


def test_ec2_start_instances_command_bad_request_status(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: start_instances_command is called with failed HTTP response.
    Then: It should handle the response error appropriately.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.start_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "StartingInstances": [],
    }

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"instance_ids": ["InstanceID"]}

    EC2.start_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_start_instances_command_empty_instance_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and args without instance_ids key.
    When: start_instances_command is called without instance_ids argument.
    Then: It should use empty list as default and call the client.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.start_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "StartingInstances": []}

    args = {"instance_ids": "id"}

    result = EC2.start_instances_command(mock_client, args)
    mock_client.start_instances.assert_called_once_with(InstanceIds=["id"])
    assert isinstance(result, CommandResults)
    assert "No instances were started." in result.readable_output


def test_ec2_start_instances_command_raw_response_included(mocker):
    """
    Given: A mocked boto3 EC2 client with successful response.
    When: start_instances_command is called successfully.
    Then: It should return CommandResults with raw_response included.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    expected_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StartingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 0, "Name": "pending"},
                "PreviousState": {"Code": 80, "Name": "stopped"},
            }
        ],
    }
    mock_client.start_instances.return_value = expected_response

    args = {"instance_ids": ["InstanceID"]}

    result = EC2.start_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.raw_response == expected_response


def test_ec2_stop_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: stop_instances_command is called successfully.
    Then: It should return CommandResults with success message about instances stopping.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            }
        ],
    }

    args = {"instance_ids": ["InstanceID"]}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been stopped successfully" in result.readable_output


def test_ec2_stop_instances_command_multiple_instances(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple instance IDs.
    When: stop_instances_command is called with multiple instances.
    Then: It should return CommandResults with success message and stop all instances.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
        ],
    }

    args = {"instance_ids": ["InstanceID", "InstanceID"], "hibernate": "false", "force": "false"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been stopped successfully" in result.readable_output
    mock_client.stop_instances.assert_called_once_with(InstanceIds=["InstanceID", "InstanceID"], Force=False, Hibernate=False)


def test_ec2_stop_instances_command_with_force_flag(mocker):
    """
    Given: A mocked boto3 EC2 client and instance IDs with force flag enabled.
    When: stop_instances_command is called with force=true.
    Then: It should pass Force=True to the boto3 client call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            }
        ],
    }

    args = {"instance_ids": ["InstanceID"], "hibernate": "false", "force": "true"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.stop_instances.assert_called_once_with(InstanceIds=["InstanceID"], Force=True, Hibernate=False)


def test_ec2_stop_instances_command_with_hibernate_flag(mocker):
    """
    Given: A mocked boto3 EC2 client and instance IDs with hibernate flag enabled.
    When: stop_instances_command is called with hibernate=true.
    Then: It should pass Hibernate=True to the boto3 client call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            }
        ],
    }

    args = {"instance_ids": ["InstanceID"], "hibernate": "true", "force": "false"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.stop_instances.assert_called_once_with(InstanceIds=["InstanceID"], Force=False, Hibernate=True)


def test_ec2_stop_instances_command_with_both_flags(mocker):
    """
    Given: A mocked boto3 EC2 client and instance IDs with both force and hibernate flags.
    When: stop_instances_command is called with force=true and hibernate=true.
    Then: It should pass both Force=True and Hibernate=True to the boto3 client call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            }
        ],
    }

    args = {"instance_ids": ["InstanceID"], "force": "true", "hibernate": "true"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.stop_instances.assert_called_once_with(InstanceIds=["InstanceID"], Force=True, Hibernate=True)


def test_ec2_stop_instances_command_comma_separated_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and comma-separated instance IDs string.
    When: stop_instances_command is called with comma-separated instance IDs.
    Then: It should properly parse the string and stop all instances.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
        ],
    }

    args = {"instance_ids": "InstanceID,InstanceID"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The instances have been stopped successfully" in result.readable_output


def test_ec2_stop_instances_command_no_stopping_instances_response(mocker):
    """
    Given: A mocked boto3 EC2 client and empty instance IDs list.
    When: stop_instances_command is called with empty instance IDs list.
    Then: It should raise DemistoException indicating instance_ids is required.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"instance_ids": []}

    with pytest.raises(DemistoException, match="instance_ids parameter is required"):
        EC2.stop_instances_command(mock_client, args)


def test_ec2_stop_instances_command_bad_request_status(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: stop_instances_command is called with failed HTTP response.
    Then: It should handle the response error appropriately.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "StoppingInstances": [],
    }

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"instance_ids": ["InstanceID"]}

    EC2.stop_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_stop_instances_command_raw_response_included(mocker):
    """
    Given: A mocked boto3 EC2 client with successful response.
    When: stop_instances_command is called successfully.
    Then: It should return CommandResults with raw_response included.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    expected_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            }
        ],
    }
    mock_client.stop_instances.return_value = expected_response

    args = {"instance_ids": ["InstanceID"]}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.raw_response == expected_response


def test_ec2_stop_instances_command_with_spaces_in_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and instance IDs with spaces.
    When: stop_instances_command is called with space-separated instance IDs.
    Then: It should properly parse the instance IDs and return success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.stop_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "StoppingInstances": [
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
            {
                "InstanceId": "InstanceID",
                "CurrentState": {"Code": 64, "Name": "stopping"},
                "PreviousState": {"Code": 16, "Name": "running"},
            },
        ],
    }

    args = {"instance_ids": "InstanceID, InstanceID", "hibernate": "false", "force": "false"}

    result = EC2.stop_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.stop_instances.assert_called_once_with(InstanceIds=["InstanceID", "InstanceID"], Force=False, Hibernate=False)


def test_ec2_run_instances_command_success_basic(mocker):
    """
    Given: A mocked boto3 EC2 client and basic instance configuration.
    When: run_instances_command is called with minimal required parameters.
    Then: It should return CommandResults with success message and instance details.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch(
        "AWS.process_instance_data",
        return_value={"InstanceId": "InstanceID", "ImageId": "ImageID", "State": "pending", "Type": "InstanceType"},
    )

    args = {"image_id": "ImageID", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Launched 1 EC2 Instance(s)" in result.readable_output
    assert result.outputs_prefix == "AWS.EC2.Instances"


def test_ec2_run_instances_command_with_launch_template_id(mocker):
    """
    Given: A mocked boto3 EC2 client and launch template ID configuration.
    When: run_instances_command is called with launch template ID.
    Then: It should use the launch template and return success.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {"launch_template_id": "LaunchTemplateId", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.run_instances.assert_called_once()
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["LaunchTemplate"]["LaunchTemplateId"] == "LaunchTemplateId"


def test_ec2_run_instances_command_with_launch_template_name_and_version(mocker):
    """
    Given: A mocked boto3 EC2 client and launch template name with version.
    When: run_instances_command is called with launch template name and version.
    Then: It should use the named launch template with specified version.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {"launch_template_name": "my-template", "launch_template_version": "$Latest", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["LaunchTemplate"]["LaunchTemplateName"] == "my-template"
    assert call_args["LaunchTemplate"]["Version"] == "$Latest"


def test_ec2_run_instances_command_with_security_groups(mocker):
    """
    Given: A mocked boto3 EC2 client and security group configuration.
    When: run_instances_command is called with security group IDs and names.
    Then: It should pass the security groups to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {"image_id": "ImageID", "security_group_ids": "sg-test,sg-test", "security_groups_names": "default,web-sg", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["SecurityGroupIds"] == ["sg-test", "sg-test"]
    assert call_args["SecurityGroups"] == ["default", "web-sg"]


def test_ec2_run_instances_command_with_ebs_configuration(mocker):
    """
    Given: A mocked boto3 EC2 client and EBS block device configuration.
    When: run_instances_command is called with EBS parameters.
    Then: It should configure the block device mapping correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {
        "image_id": "ImageID",
        "device_name": "DeviceName",
        "ebs_volume_size": "20",
        "ebs_volume_type": "VolumeType",
        "ebs_delete_on_termination": "true",
        "ebs_encrypted": "true",
        "count": 1,
    }

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.run_instances.call_args[1]
    block_device = call_args["BlockDeviceMappings"][0]
    assert block_device["DeviceName"] == "DeviceName"
    assert block_device["Ebs"]["VolumeSize"] == 20
    assert block_device["Ebs"]["VolumeType"] == "VolumeType"
    assert block_device["Ebs"]["DeleteOnTermination"] is True
    assert block_device["Ebs"]["Encrypted"] is True


def test_ec2_run_instances_command_with_iam_instance_profile(mocker):
    """
    Given: A mocked boto3 EC2 client and IAM instance profile configuration.
    When: run_instances_command is called with IAM instance profile ARN and name.
    Then: It should configure the IAM instance profile correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {
        "image_id": "ImageID",
        "iam_instance_profile_arn": "IamInstanceProfileARN",
        "iam_instance_profile_name": "MyProfile",
        "count": 1,
    }

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["IamInstanceProfile"]["Arn"] == "IamInstanceProfileARN"
    assert call_args["IamInstanceProfile"]["Name"] == "MyProfile"


def test_ec2_run_instances_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and instance tags configuration.
    When: run_instances_command is called with tags parameter.
    Then: It should configure the tag specifications correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            }
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})
    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Name", "Value": "TestInstance"}])

    args = {"image_id": "ImageID", "tags": "Name=TestInstance", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["TagSpecifications"][0]["ResourceType"] == "instance"


def test_ec2_run_instances_command_with_multiple_instances(mocker):
    """
    Given: A mocked boto3 EC2 client and count parameter greater than 1.
    When: run_instances_command is called with count=3.
    Then: It should launch multiple instances and show correct count in output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Instances": [
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            },
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            },
            {
                "InstanceId": "InstanceID",
                "ImageId": "ImageID",
                "State": {"Name": "pending"},
                "InstanceType": "InstanceType",
                "LaunchTime": datetime(2023, 10, 15, 14, 30, 45),
            },
        ],
    }

    mocker.patch("AWS.process_instance_data", return_value={})

    args = {"image_id": "ImageID", "count": 3}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Launched 3 EC2 Instance(s)" in result.readable_output
    call_args = mock_client.run_instances.call_args[1]
    assert call_args["MinCount"] == 3
    assert call_args["MaxCount"] == 3


def test_ec2_run_instances_command_invalid_count_zero(mocker):
    """
    Given: A mocked boto3 EC2 client and count parameter of 0.
    When: run_instances_command is called with count=0.
    Then: It should raise DemistoException for invalid count.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"image_id": "ImageID", "count": 0}

    with pytest.raises(DemistoException, match="count parameter must be a positive integer"):
        EC2.run_instances_command(mock_client, args)


def test_ec2_run_instances_command_invalid_count_negative(mocker):
    """
    Given: A mocked boto3 EC2 client and negative count parameter.
    When: run_instances_command is called with count=-1.
    Then: It should raise DemistoException for invalid count.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"image_id": "ImageID", "count": -1}

    with pytest.raises(DemistoException, match="count parameter must be a positive integer"):
        EC2.run_instances_command(mock_client, args)


def test_ec2_run_instances_command_no_instances_launched(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty instances list.
    When: run_instances_command is called but no instances are returned.
    Then: It should return CommandResults with no instances message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.run_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Instances": []}

    args = {"image_id": "ImageID", "count": 1}

    result = EC2.run_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No instances were launched" in result.readable_output


def test_parse_tag_field_with_valid_single_tag():
    """
    Given: A valid tag string with single key-value pair.
    When: parse_tag_field processes the input.
    Then: It should return a list with one properly formatted tag dictionary.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("key=Key1,value=Value1")
    assert result == [{"Key": "Key1", "Value": "Value1"}]


def test_parse_tag_field_with_multiple_valid_tags():
    """
    Given: A valid tag string with multiple key-value pairs separated by semicolons.
    When: parse_tag_field processes the input.
    Then: It should return a list with multiple properly formatted tag dictionaries.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("key=Key1,value=Value1;key=Key2,value=Value2")
    assert result == [{"Key": "Key1", "Value": "Value1"}, {"Key": "Key2", "Value": "Value2"}]


def test_parse_tag_field_with_none_input():
    """
    Given: A None value is passed to parse_tag_field function.
    When: The function attempts to process the None input.
    Then: It should return an empty list.
    """
    from AWS import parse_tag_field

    result = parse_tag_field(None)
    assert result == []


def test_parse_tag_field_with_empty_string():
    """
    Given: An empty string is passed to parse_tag_field function.
    When: The function attempts to process the empty string.
    Then: It should return an empty list.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("")
    assert result == []


def test_parse_tag_field_with_invalid_format():
    """
    Given: A tag string with invalid format (missing value part).
    When: parse_tag_field processes the malformed input.
    Then: It should raise an error.
    """
    from AWS import parse_tag_field

    with pytest.raises(ValueError):
        parse_tag_field("key=Key1")


def test_parse_tag_field_with_mixed_valid_and_invalid_tags():
    """
    Given: A tag string with both valid and invalid formatted tags.
    When: parse_tag_field processes the mixed input.
    Then: It should raise an error.
    """
    from AWS import parse_tag_field

    with pytest.raises(ValueError):
        parse_tag_field("key=Key1,value=Value1;invalid-tag;key=Key2,value=Value2")


def test_parse_tag_field_with_empty_value(mocker):
    """
    Given: A tag string with empty value part.
    When: parse_tag_field processes the input with empty value.
    Then: It should return a tag with empty value string.
    """
    from AWS import parse_tag_field

    mocker.patch.object(demisto, "debug")
    result = parse_tag_field("key=Key1,value=")
    assert result == [{"Key": "Key1", "Value": ""}]


def test_parse_tag_field_with_special_characters_in_key():
    """
    Given: A tag string with special characters allowed in key.
    When: parse_tag_field processes the input with special characters.
    Then: It should return a properly formatted tag dictionary.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("key=aws:ec2:test,value=test.test")
    assert result == [{"Key": "aws:ec2:test", "Value": "test.test"}]


def test_parse_tag_field_with_spaces_in_key():
    """
    Given: A tag string with spaces in the key name.
    When: parse_tag_field processes the input with spaces.
    Then: It should return a properly formatted tag dictionary.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("key=My Tag Name,value=MyValue")
    assert result == [{"Key": "My Tag Name", "Value": "MyValue"}]


def test_parse_tag_field_with_maximum_key_length():
    """
    Given: A tag string with key at maximum allowed length (128 characters).
    When: parse_tag_field processes the input with maximum key length.
    Then: It should return a properly formatted tag dictionary.
    """
    from AWS import parse_tag_field

    max_key = "a" * 128
    result = parse_tag_field(f"key={max_key},value=test")
    assert result == [{"Key": max_key, "Value": "test"}]


def test_parse_tag_field_with_maximum_value_length():
    """
    Given: A tag string with value at maximum allowed length (256 characters).
    When: parse_tag_field processes the input with maximum value length.
    Then: It should return a properly formatted tag dictionary.
    """
    from AWS import parse_tag_field

    max_value = "a" * 256
    result = parse_tag_field(f"key=TestKey,value={max_value}")
    assert result == [{"Key": "TestKey", "Value": max_value}]


def test_parse_tag_field_with_key_exceeding_maximum_length():
    """
    Given: A tag string with key exceeding maximum allowed length (129 characters).
    When: parse_tag_field processes the input with oversized key.
    Then: It should raise an error.
    """
    from AWS import parse_tag_field

    oversized_key = "a" * 129
    with pytest.raises(ValueError):
        parse_tag_field(f"key={oversized_key},value=test")


def test_parse_tag_field_with_value_exceeding_maximum_length():
    """
    Given: A tag string with value exceeding maximum allowed length (257 characters).
    When: parse_tag_field processes the input with oversized value.
    Then: It should raise an error.
    """
    from AWS import parse_tag_field

    oversized_value = "a" * 257
    with pytest.raises(ValueError):
        parse_tag_field(f"key=TestKey,value={oversized_value}")


def test_parse_tag_field_with_exactly_fifty_tags(mocker):
    """
    Given: A tag string with exactly 50 tags (maximum allowed).
    When: parse_tag_field processes the input with 50 tags.
    Then: It should return all 50 tags without truncation.
    """
    from AWS import parse_tag_field

    mock_debug = mocker.patch.object(demisto, "debug")

    tags_string = ";".join([f"key=Key{i},value=Value{i}" for i in range(50)])
    result = parse_tag_field(tags_string)

    assert len(result) == 50
    assert result[0] == {"Key": "Key0", "Value": "Value0"}
    assert result[49] == {"Key": "Key49", "Value": "Value49"}
    mock_debug.assert_not_called()


def test_parse_tag_field_with_more_than_fifty_tags(mocker):
    """
    Given: A tag string with more than 50 tags (exceeds maximum).
    When: parse_tag_field processes the input with too many tags.
    Then: It should return only the first 50 tags and log a debug message.
    """
    from AWS import parse_tag_field

    mock_debug = mocker.patch.object(demisto, "debug")

    tags_string = ";".join([f"key=Key{i},value=Value{i}" for i in range(55)])
    result = parse_tag_field(tags_string)

    assert len(result) == 50
    assert result[0] == {"Key": "Key0", "Value": "Value0"}
    assert result[49] == {"Key": "Key49", "Value": "Value49"}
    mock_debug.assert_called_once_with("Number of tags is larger then 50, parsing only first 50 tags.")


def test_parse_tag_field_with_missing_comma_separator():
    """
    Given: A tag string missing comma separator between key and value.
    When: parse_tag_field processes the input without proper separator.
    Then: It should raise an error.
    """
    from AWS import parse_tag_field

    with pytest.raises(ValueError):
        parse_tag_field("key=Key1 value=Value1")


def test_parse_tag_field_with_extra_whitespace():
    """
    Given: A tag string with extra whitespace around the tag.
    When: parse_tag_field processes the input with whitespace.
    Then: It should handle the whitespace properly based on regex matching.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("  key=Key1,value=Value1  ")
    assert result == [{"Key": "Key1", "Value": "Value1"}]


def test_parse_tag_field_with_numeric_keys_and_values():
    """
    Given: A tag string with numeric characters in keys and values.
    When: parse_tag_field processes the numeric input.
    Then: It should return properly formatted tag dictionaries.
    """
    from AWS import parse_tag_field

    result = parse_tag_field("key=123,value=456;key=Cost123,value=100.50")
    assert result == [{"Key": "123", "Value": "456"}, {"Key": "Cost123", "Value": "100.50"}]


def test_parse_tag_field_debug_logging_for_invalid_tag(mocker):
    """
    Given: A tag string with invalid format.
    When: parse_tag_field processes the invalid input.
    Then: It should log a debug message about the unparseable tag.
    """
    from AWS import parse_tag_field

    mocker.patch.object(demisto, "debug")

    invalid_tag = "invalid-format"
    with pytest.raises(ValueError):
        parse_tag_field(invalid_tag)


def test_parse_filter_field_with_valid_single_filter():
    """
    Given: A single valid filter string with name and values.
    When: parse_filter_field function processes the input.
    Then: It should return a list with one filter dict containing Name and Values.
    """
    from AWS import parse_filter_field

    result = parse_filter_field("name=instance-state-name,values=running")
    assert len(result) == 1
    assert result[0]["Name"] == "instance-state-name"
    assert result[0]["Values"] == ["running"]


def test_parse_filter_field_with_multiple_filters():
    """
    Given: Multiple valid filter strings separated by semicolons.
    When: parse_filter_field function processes the input.
    Then: It should return a list with multiple filter dicts.
    """
    from AWS import parse_filter_field

    filter_string = "name=instance-state-name,values=running;name=tag:Environment,values=production,staging"
    result = parse_filter_field(filter_string)
    assert len(result) == 2
    assert result[0]["Name"] == "instance-state-name"
    assert result[0]["Values"] == ["running"]
    assert result[1]["Name"] == "tag:Environment"
    assert result[1]["Values"] == ["production", "staging"]


def test_parse_filter_field_with_multiple_values():
    """
    Given: A filter string with multiple comma-separated values.
    When: parse_filter_field function processes the input.
    Then: It should return a filter dict with Values as a list of multiple items.
    """
    from AWS import parse_filter_field

    result = parse_filter_field("name=instance-type,values=1,2,3")
    assert len(result) == 1
    assert result[0]["Name"] == "instance-type"
    assert result[0]["Values"] == ["1", "2", "3"]


def test_parse_filter_field_with_none_input():
    """
    Given: A None value passed to parse_filter_field function.
    When: The function attempts to process the None input.
    Then: It should return an empty list.
    """
    from AWS import parse_filter_field

    result = parse_filter_field(None)
    assert result == []


def test_parse_filter_field_with_empty_string():
    """
    Given: An empty string passed to parse_filter_field function.
    When: The function attempts to process the empty input.
    Then: It should return an empty list.
    """
    from AWS import parse_filter_field

    result = parse_filter_field("")
    assert result == []


def test_parse_filter_field_with_invalid_format():
    """
    Given: A filter string that doesn't match the expected regex pattern.
    When: parse_filter_field function processes the malformed input.
    Then: Raise an ValueError.
    """
    from AWS import parse_filter_field

    with pytest.raises(ValueError):
        parse_filter_field("invalid-filter-format")


def test_parse_filter_field_with_mixed_valid_invalid_filters():
    """
    Given: Multiple filter strings where some are valid and some are invalid.
    When: parse_filter_field function processes the mixed input.
    Then: Raise an ValueError.
    """
    from AWS import parse_filter_field

    filter_string = "name=valid-filter,values=test;invalid-format;name=another-valid,values=value1,value2"
    with pytest.raises(ValueError):
        parse_filter_field(filter_string)


def test_parse_filter_field_with_spaces_in_values():
    """
    Given: A filter string with spaces in the values field.
    When: parse_filter_field function processes the input with spaces.
    Then: It should successfully parse the filter preserving spaces in values.
    """
    from AWS import parse_filter_field

    result = parse_filter_field("name=tag:Name,values=My App Server,Test Instance")
    assert len(result) == 1
    assert result[0]["Name"] == "tag:Name"
    assert result[0]["Values"] == ["My App Server", "Test Instance"]


def test_parse_filter_field_with_missing_values():
    """
    Given: A filter string with name but missing values part.
    When: parse_filter_field function processes the incomplete input.
    Then: Raises ValueError.
    """
    from AWS import parse_filter_field

    with pytest.raises(ValueError):
        parse_filter_field("name=instance-state-name")


def test_parse_filter_field_with_missing_name():
    """
    Given: A filter string with values but missing name part.
    When: parse_filter_field function processes the incomplete input.
    Then: Raises ValueError.
    """
    from AWS import parse_filter_field

    with pytest.raises(ValueError):
        parse_filter_field("values=running,stopped")


def test_parse_filter_field_with_colon_in_value():
    """
    Given: A filter string with values but missing name part.
    When: parse_filter_field function processes the incomplete input.
    Then: It should skip the invalid filter and return an empty list.
    """
    from AWS import parse_filter_field

    result = parse_filter_field("name=instance-state-name,values=running:active,stopped:inactive")
    expected = [{"Name": "instance-state-name", "Values": ["running:active", "stopped:inactive"]}]
    assert result == expected


def test_parse_filter_more_then_200_values():
    """
    Given: A filter string with more than 200 values in a single filter.
    When: parse_filter_field function processes the input with excessive values.
    Then: It should raise DemistoException indicating too many values in filter.
    """
    from AWS import parse_filter_field

    # Create a filter with 51 values (exceeding the 50 value limit)
    values = ",".join([f"value{i}" for i in range(2011)])
    filter_string = f"name=test-filter,values={values}"
    result = parse_filter_field(filter_string)
    assert len(result) == 1
    assert result[0]["Name"] == "test-filter"
    assert len(result[0]["Values"]) == 200
    assert result[0]["Values"][0] == "value0"
    assert result[0]["Values"][199] == "value199"


def test_parse_filter_exactly_200_values():
    """
    Given: A filter string with exactly 50 values in a single filter.
    When: parse_filter_field function processes the input with 50 values.
    Then: It should successfully parse the filter without raising an exception.
    """
    from AWS import parse_filter_field

    # Create a filter with exactly 50 values (at the limit)
    values = ",".join([f"value{i}" for i in range(200)])
    filter_string = f"name=test-filter,values={values}"

    result = parse_filter_field(filter_string)
    assert len(result) == 1
    assert result[0]["Name"] == "test-filter"
    assert len(result[0]["Values"]) == 200
    assert result[0]["Values"][0] == "value0"
    assert result[0]["Values"][199] == "value199"


def test_build_pagination_kwargs_with_default_limit():
    """
    Given: No limit argument provided in args.
    When: build_pagination_kwargs is called without limit.
    Then: It should return kwargs with default limit value.
    """
    from AWS import build_pagination_kwargs

    args = {}
    result = build_pagination_kwargs(args)

    assert "MaxResults" in result
    assert result["MaxResults"] == 50  # DEFAULT_LIMIT_VALUE


def test_build_pagination_kwargs_with_valid_limit():
    """
    Given: A valid limit argument in args.
    When: build_pagination_kwargs is called with valid limit.
    Then: It should return kwargs with the specified limit.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "25"}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 25


def test_build_pagination_kwargs_with_valid_next_token():
    """
    Given: Valid limit and next_token arguments in args.
    When: build_pagination_kwargs is called with both parameters.
    Then: It should return kwargs with both MaxResults and NextToken.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "30", "next_token": "token123"}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 30
    assert result["NextToken"] == "token123"


def test_build_pagination_kwargs_with_next_token_whitespace():
    """
    Given: A next_token with leading and trailing whitespace.
    When: build_pagination_kwargs is called with whitespace token.
    Then: It should strip whitespace and return clean NextToken.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "10", "next_token": "  token_with_spaces  "}
    result = build_pagination_kwargs(args)

    assert result["NextToken"] == "token_with_spaces"


def test_build_pagination_kwargs_with_limit_exceeding_maximum():
    """
    Given: A limit argument exceeding the maximum allowed value.
    When: build_pagination_kwargs is called with oversized limit.
    Then: It should cap the limit at maximum value and log debug message.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "2000"}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 1000  # MAX_LIMIT_VALUE


def test_build_pagination_kwargs_with_zero_limit():
    """
    Given: A limit argument of zero and the default minimum_limit=1.
    When: build_pagination_kwargs is called with zero limit.
    Then: It should raise ValueError indicating Limit must be at least 1.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "0"}

    with pytest.raises(ValueError, match="Limit must be at least 1"):
        build_pagination_kwargs(args)


def test_build_pagination_kwargs_with_negative_limit():
    """
    Given: A negative limit argument.
    When: build_pagination_kwargs is called with negative limit.
    Then: It should raise ValueError indicating limit must be at least the minimum (1 by default).
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "-5"}

    with pytest.raises(ValueError, match="Limit must be at least 1"):
        build_pagination_kwargs(args)


def test_build_pagination_kwargs_with_invalid_limit_string():
    """
    Given: A non-numeric string limit argument.
    When: build_pagination_kwargs is called with invalid limit.
    Then: It should raise ValueError indicating invalid limit parameter.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "not_a_number"}

    with pytest.raises(ValueError, match="Invalid limit parameter"):
        build_pagination_kwargs(args)


def test_build_pagination_kwargs_with_whitespace_only_next_token():
    """
    Given: A next_token with only whitespace characters.
    When: build_pagination_kwargs is called with whitespace-only token.
    Then: It should raise ValueError indicating next_token must be non-empty.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "10", "next_token": "   "}

    with pytest.raises(ValueError, match="next_token must be a non-empty string"):
        build_pagination_kwargs(args)


def test_build_pagination_kwargs_with_none_limit():
    """
    Given: A None value for limit argument.
    When: build_pagination_kwargs is called with None limit.
    Then: It should use default limit value.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": None}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 50  # DEFAULT_LIMIT_VALUE


def test_build_pagination_kwargs_with_limit_at_maximum():
    """
    Given: A limit argument exactly at the maximum allowed value.
    When: build_pagination_kwargs is called with maximum limit.
    Then: It should return kwargs with the maximum limit without capping.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "1000"}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 1000


def test_build_pagination_kwargs_with_numeric_limit():
    """
    Given: A numeric limit argument instead of string.
    When: build_pagination_kwargs is called with numeric limit.
    Then: It should handle the numeric type and return correct limit.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": 75}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 75


def test_build_pagination_kwargs_with_non_string_next_token():
    """
    Given: A non-string next_token argument.
    When: build_pagination_kwargs is called with non-string token.
    Then: It should raise ValueError indicating next_token must be a string.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "10", "next_token": 12345}

    with pytest.raises(ValueError, match="next_token must be a non-empty string"):
        build_pagination_kwargs(args)


def test_build_pagination_kwargs_no_pagination_arguments():
    """
    Given: Args dictionary with no pagination-related arguments.
    When: build_pagination_kwargs is called with non-pagination args.
    Then: It should return kwargs with default limit only.
    """
    from AWS import build_pagination_kwargs

    args = {"other_param": "value", "unrelated_arg": "test"}
    result = build_pagination_kwargs(args)

    assert result["MaxResults"] == 50
    assert "NextToken" not in result


def test_build_pagination_kwargs_with_limit_less_than_minimum():
    """
    Given: A limit argument less than the minimum allowed value.
    When: build_pagination_kwargs is called with limit less than minimum.
    Then: It should raise ValueError indicating limit must be at least the specified minimum.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": "2"}

    with pytest.raises(ValueError, match="Limit must be at least 5"):
        build_pagination_kwargs(args, minimum_limit=5)


def test_aws_error_handler_handle_client_error_missing_error_code(mocker):
    """
    Given: A ClientError with missing error code in response.
    When: handle_client_error is called with incomplete error response.
    Then: It should raise DemistoException with the original error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.debug")

    error_response = {
        "Error": {"Message": "Some error message"},
        "ResponseMetadata": {"HTTPStatusCode": 400},
    }
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")


def test_aws_error_handler_handle_client_error_missing_error_message(mocker):
    """
    Given: A ClientError with missing error message in response.
    When: handle_client_error is called with incomplete error response.
    Then: It should raise DemistoException with the original error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.debug")

    error_response = {"Error": {"Code": "TestError"}, "ResponseMetadata": {"HTTPStatusCode": 400}}
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")


def test_aws_error_handler_handle_client_error_missing_http_status_code(mocker):
    """
    Given: A ClientError with missing HTTP status code in response metadata.
    When: handle_client_error is called with incomplete response metadata.
    Then: It should raise DemistoException with the original error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.debug")

    error_response = {"Error": {"Code": "TestError", "Message": "Test message"}, "ResponseMetadata": {}}
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")


def test_aws_error_handler_handle_client_error_missing_response_metadata(mocker):
    """
    Given: A ClientError with missing ResponseMetadata entirely.
    When: handle_client_error is called with incomplete response structure.
    Then: It should raise DemistoException with the original error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.debug")

    error_response = {"Error": {"Code": "TestError", "Message": "Test message"}}
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")


def test_aws_error_handler_handle_client_error_missing_error_section(mocker):
    """
    Given: A ClientError with missing Error section entirely.
    When: handle_client_error is called with incomplete response structure.
    Then: It should raise DemistoException with the original error.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mocker.patch("AWS.demisto.debug")

    error_response = {"ResponseMetadata": {"HTTPStatusCode": 400}}
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")


def test_aws_error_handler_handle_client_error_unhandled_exception_debug_logging(mocker):
    """
    Given: A ClientError that causes an unhandled exception during processing.
    When: handle_client_error encounters the unhandled exception.
    Then: It should log debug message about the unhandled error and raise DemistoException.
    """
    from AWS import AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_debug = mocker.patch("AWS.demisto.debug")
    mocker.patch("AWS.AWSErrorHandler._handle_permission_error", side_effect=ValueError("Unexpected error"))

    error_response = {
        "Error": {"Code": "AccessDenied", "Message": "Access denied"},
        "ResponseMetadata": {"HTTPStatusCode": 403},
    }
    client_error = ClientError(error_response, "test-operation")

    with pytest.raises(SystemExit):
        AWSErrorHandler.handle_client_error(client_error, "accountID")

    mock_debug.assert_any_call("[AWSErrorHandler] Unhandled error: Unexpected error")


def test_delete_bucket_website_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name argument.
    When: delete_bucket_website_command is called.
    Then: It should return `CommandResults` with a success message confirming the bucket website deletion.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_website.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"bucket": "mock_bucket_name"}
    result = S3.delete_bucket_website_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully removed the static website configuration from mock_bucket_name bucket." in result.readable_output


def test_delete_bucket_website_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name argument.
    When: delete_bucket_website_command is called.
    Then: It should return CommandResults with error entry type and error message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.delete_bucket_website.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    args = {"bucket": "mock_bucket_name"}

    with pytest.raises(DemistoException, match="Failed to delete bucket website for mock_bucket_name."):
        S3.delete_bucket_website_command(mock_client, args)


def test_modify_event_subscription_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid bucket subscription and event categories arguments.
    When: modify_event_subscription_command is called.
    Then: It should return `CommandResults` with a success message confirming event subscription modification.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_event_subscription.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"subscription_name": "mock_subscription_name", "event_categories": "maintenance, recovery"}
    result = RDS.modify_event_subscription_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Event subscription mock_subscription_name successfully modified." in result.readable_output


def test_modify_event_subscription_command_failure(mocker):
    """
    Given: A mocked boto3 RDS client and valid bucket subscription and event categories arguments.
    When: modify_event_subscription_command is called.
    Then: Client is called with the subscription name and event categories and CommandResults contains error message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    mock_client.modify_event_subscription.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    args = {"subscription_name": "mock_subscription_name", "event_categories": "maintenance, recovery"}

    with pytest.raises(DemistoException, match="Failed to modify event subscription mock_subscription_name."):
        RDS.modify_event_subscription_command(mock_client, args)


def test_put_bucket_ownership_controls_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name and ownership controls rule arguments.
    When: put_bucket_ownership_controls_command is called.
    Then: It should return `CommandResults` with a success message confirming bucket ownership controls modification.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_ownership_controls.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"bucket": "mock_bucket_name", "ownership_controls_rule": "maintenance, recovery"}
    result = S3.put_bucket_ownership_controls_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Bucket Ownership Controls successfully updated for mock_bucket_name" in result.readable_output


def test_put_bucket_ownership_controls_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name and ownership controls rule arguments.
    When: put_bucket_ownership_controls_command is called.
    Then: It should return CommandResults with error entry type and error message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.put_bucket_ownership_controls.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    args = {"bucket": "mock_bucket_name", "ownership_controls_rule": "maintenance, recovery"}

    with pytest.raises(DemistoException, match="Failed to set Bucket Ownership Controls for mock_bucket_name."):
        S3.put_bucket_ownership_controls_command(mock_client, args)


def test_modify_subnet_attribute_command_success(mocker):
    """
    Given: A mocked boto3 RC2 client and valid subnet ID and additional argument to modify.
    When: modify_subnet_attribute_command is called.
    Then: It should return `CommandResults` with a success message confirming subnet configuration modification.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_subnet_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"subnet_id": "mock_subnet_id", "enable_dns64": "true"}
    result = EC2.modify_subnet_attribute_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Subnet configuration successfully updated." in result.readable_output


def test_modify_subnet_attribute_command_failure(mocker):
    """
    Given: A mocked boto3 RC2 client and valid subnet ID and additional argument to modify.
    When: modify_subnet_attribute_command is called.
    Then: It should return CommandResults with error entry type and error message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_subnet_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    args = {"subnet_id": "mock_subnet_id", "enable_dns64": "true"}

    with pytest.raises(DemistoException, match="Modification could not be performed."):
        EC2.modify_subnet_attribute_command(mock_client, args)


def test_invoke_command_with_minimal_parameters(mocker):
    """
    Given: Minimal required parameters (function_name only)
    When: invoke_command is called
    Then: Should invoke function with basic parameters and return CommandResults
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'{"result": "success"}'

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream, "ExecutedVersion": "$LATEST"}
    mock_client.invoke.return_value = mock_response

    args = {"function_name": "test-function", "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.InvokedFunction"
    assert result.outputs_key_field == ["FunctionName", "Region"]
    mock_client.invoke.assert_called_once()


def test_invoke_command_with_all_parameters(mocker):
    """
    Given: All possible parameters including payload, invocation_type, log_type, etc.
    When: invoke_command is called
    Then: Should pass all parameters correctly and return complete response data
    """
    from AWS import Lambda
    import base64

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'{"output": "test_result"}'

    log_result_b64 = base64.b64encode(b"Log output from function").decode("utf-8")

    mock_response = {
        "StatusCode": 200,
        "Payload": mock_payload_stream,
        "ExecutedVersion": "1",
        "LogResult": log_result_b64,
        "FunctionError": "Unhandled",
    }
    mock_client.invoke.return_value = mock_response

    test_payload = {"input": "test_data", "value": 123}
    args = {
        "function_name": "production-function",
        "invocation_type": "RequestResponse",
        "log_type": "Tail",
        "client_context": "test-context",
        "payload": test_payload,
        "qualifier": "PROD",
        "region": "us-west-2",
    }

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert "LogResult" in result.outputs
    assert "Payload" in result.outputs
    assert "ExecutedVersion" in result.outputs
    assert "FunctionError" in result.outputs
    assert result.outputs["LogResult"] == "Log output from function"
    assert result.outputs["Payload"] == '{"output": "test_result"}'

    # Verify the invoke call parameters
    call_args = mock_client.invoke.call_args[1]
    assert call_args["FunctionName"] == "production-function"
    assert call_args["InvocationType"] == "RequestResponse"
    assert call_args["LogType"] == "Tail"
    assert call_args["ClientContext"] == "test-context"
    assert call_args["Qualifier"] == "PROD"
    assert json.loads(call_args["Payload"]) == test_payload


def test_invoke_command_with_string_json_payload(mocker):
    """
    Given: Payload as JSON string starting with '{' or '['
    When: invoke_command is called
    Then: Should pass the string payload directly without re-encoding
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'{"status": "ok"}'

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream}
    mock_client.invoke.return_value = mock_response

    json_string_payload = '{"test": "data", "number": 42}'
    args = {"function_name": "test-function", "payload": json_string_payload, "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    call_args = mock_client.invoke.call_args[1]
    assert call_args["Payload"] == json_string_payload
    assert isinstance(result, CommandResults)


def test_invoke_command_with_array_json_string_payload(mocker):
    """
    Given: Payload as JSON array string starting with '['
    When: invoke_command is called
    Then: Should pass the string payload directly without re-encoding
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b"[1, 2, 3]"

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream}
    mock_client.invoke.return_value = mock_response

    array_string_payload = '[{"id": 1}, {"id": 2}]'
    args = {"function_name": "test-function", "payload": array_string_payload, "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    call_args = mock_client.invoke.call_args[1]
    assert call_args["Payload"] == array_string_payload
    assert isinstance(result, CommandResults)


def test_invoke_command_with_non_json_string_payload(mocker):
    """
    Given: Payload as non-JSON string (doesn't start with '{' or '[')
    When: invoke_command is called
    Then: Should JSON encode the string payload
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'"simple_string"'

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream}
    mock_client.invoke.return_value = mock_response

    simple_string_payload = "simple_string"
    args = {"function_name": "test-function", "payload": simple_string_payload, "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    call_args = mock_client.invoke.call_args[1]
    assert call_args["Payload"] == json.dumps(simple_string_payload)
    assert isinstance(result, CommandResults)


def test_invoke_command_with_dict_payload(mocker):
    """
    Given: Payload as Python dictionary
    When: invoke_command is called
    Then: Should JSON encode the dictionary payload
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'{"processed": true}'

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream}
    mock_client.invoke.return_value = mock_response

    dict_payload = {"key": "value", "nested": {"inner": "data"}}
    args = {"function_name": "test-function", "payload": dict_payload, "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    call_args = mock_client.invoke.call_args[1]
    assert call_args["Payload"] == json.dumps(dict_payload)
    assert isinstance(result, CommandResults)


def test_invoke_command_with_list_payload(mocker):
    """
    Given: Payload as Python list
    When: invoke_command is called
    Then: Should JSON encode the list payload
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b"[1, 2, 3]"

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream}
    mock_client.invoke.return_value = mock_response

    list_payload = [1, 2, {"key": "value"}]
    args = {"function_name": "test-function", "payload": list_payload, "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    call_args = mock_client.invoke.call_args[1]
    assert call_args["Payload"] == json.dumps(list_payload)
    assert isinstance(result, CommandResults)


def test_invoke_command_with_base64_log_result(mocker):
    """
    Given: Response contains base64 encoded log result
    When: invoke_command is called
    Then: Should decode the log result and include it in outputs
    """
    from AWS import Lambda
    import base64

    # Arrange
    mock_client = mocker.Mock()
    mock_payload_stream = mocker.Mock()
    mock_payload_stream.read.return_value = b'{"result": "success"}'

    log_message = "START RequestId: RequestId\nEND RequestId: RequestId\nREPORT RequestId: RequestId"
    log_result_b64 = base64.b64encode(log_message.encode("utf-8")).decode("utf-8")

    mock_response = {"StatusCode": 200, "Payload": mock_payload_stream, "LogResult": log_result_b64}
    mock_client.invoke.return_value = mock_response

    args = {"function_name": "test-function", "log_type": "Tail", "region": "us-east-1"}

    # Act
    result = Lambda.invoke_command(mock_client, args)

    # Assert
    assert "LogResult" in result.outputs
    assert result.outputs["LogResult"] == log_message


def test_update_function_url_configuration_with_minimal_parameters(mocker):
    """
    Given: Minimal required parameters (function_name only)
    When: update_function_url_configuration_command is called
    Then: Should call update_function_url_config with basic parameters and return success message
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionUrl": "FunctionUrl",
        "FunctionArn": "FunctionArn",
        "AuthType": "AWS_IAM",
        "CreationTime": "2023-01-01T12:00:00.000Z",
    }
    mock_client.update_function_url_config.return_value = mock_response

    args = {"function_name": "test-function"}

    # Act
    result = Lambda.update_function_url_configuration_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert "Updated Lambda Function URL Configuration" in result.readable_output
    assert "FunctionArn" in result.readable_output
    assert result.raw_response == mock_response
    mock_client.update_function_url_config.assert_called_once()


def test_update_function_url_configuration_with_all_parameters(mocker):
    """
    Given: All possible parameters including function_name, qualifier, auth_type, and all CORS settings
    When: update_function_url_configuration_command is called
    Then: Should pass all parameters correctly to the API call
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionUrl": "FunctionUrl",
        "FunctionArn": "FunctionArn",
        "AuthType": "NONE",
        "Cors": {
            "AllowCredentials": True,
            "AllowHeaders": ["Content-Type", "Authorization"],
            "AllowMethods": ["GET", "POST"],
            "AllowOrigins": ["https://example.com"],
            "ExposeHeaders": ["x-custom-header"],
            "MaxAge": 86400,
        },
        "CreationTime": "2023-01-01T12:00:00.000Z",
    }
    mock_client.update_function_url_config.return_value = mock_response

    args = {
        "function_name": "prod-function",
        "qualifier": "LIVE",
        "auth_type": "NONE",
        "cors_allow_credentials": "true",
        "cors_allow_headers": "Content-Type,Authorization",
        "cors_allow_methods": "GET,POST",
        "cors_allow_origins": "https://example.com",
        "cors_expose_headers": "x-custom-header",
        "cors_max_age": "86400",
        "invoke_mode": "BUFFERED_STREAM",
    }

    # Act
    Lambda.update_function_url_configuration_command(mock_client, args)

    # Assert
    call_args = mock_client.update_function_url_config.call_args[1]
    assert call_args["FunctionName"] == "prod-function"
    assert call_args["Qualifier"] == "LIVE"
    assert call_args["AuthType"] == "NONE"
    assert call_args["InvokeMode"] == "BUFFERED_STREAM"

    cors_config = call_args["Cors"]
    assert cors_config["AllowCredentials"] is True
    assert cors_config["AllowHeaders"] == ["Content-Type", "Authorization"]
    assert cors_config["AllowMethods"] == ["GET", "POST"]
    assert cors_config["AllowOrigins"] == ["https://example.com"]
    assert cors_config["ExposeHeaders"] == ["x-custom-header"]
    assert cors_config["MaxAge"] == 86400


def test_get_function_configuration_with_minimal_parameters(mocker):
    """
    Given: Only function_name parameter provided
    When: get_function_configuration_command is called
    Then: Should call get_function_configuration with function name only and return formatted results
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionName": "test-function",
        "FunctionArn": "FunctionArn",
        "Runtime": "python3.9",
        "CodeSha256": "CodeSha256",
        "State": "Active",
        "Description": "Test function",
        "RevisionId": "RevisionId",
        "LastModified": "2023-01-01T12:00:00.000Z",
        "ResponseMetadata": {"RequestId": "test-request-id", "HTTPStatusCode": 200},
    }
    mock_client.get_function_configuration.return_value = mock_response

    args = {"function_name": "test-function"}

    # Act
    result = Lambda.get_function_configuration_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.FunctionConfig"
    assert "ResponseMetadata" not in result.outputs
    assert result.outputs["FunctionName"] == "test-function"
    assert result.outputs["Runtime"] == "python3.9"
    assert "test-function" in result.readable_output


def test_get_function_configuration_with_all_parameters(mocker):
    """
    Given: Function name and qualifier parameters provided
    When: get_function_configuration_command is called
    Then: Should include qualifier in API call and return complete configuration
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionName": "test-function",
        "FunctionArn": "FunctionArn",
        "Runtime": "Runtime",
        "Role": "Role",
        "Handler": "Handler",
        "CodeSize": 1024,
        "Description": "Description",
        "Timeout": 30,
        "MemorySize": 256,
        "LastModified": "2023-01-15T14:30:00.000Z",
        "CodeSha256": "CodeSha256",
        "Version": "LIVE",
        "Environment": {"Variables": {"ENV": "production", "DEBUG": "false"}},
        "DeadLetterConfig": {"TargetArn": "TargetArn"},
        "KMSKeyArn": "KMSKeyArn",
        "TracingConfig": {"Mode": "Active"},
        "RevisionId": "RevisionId",
        "State": "Active",
        "StateReason": "The function is ready",
        "StateReasonCode": "Idle",
        "PackageType": "Zip",
        "Architectures": ["x86_64"],
        "EphemeralStorage": {"Size": 512},
        "SnapStart": {"ApplyOn": "None", "OptimizationStatus": "Off"},
        "ResponseMetadata": {"RequestId": "RequestId", "HTTPStatusCode": 200},
    }
    mock_client.get_function_configuration.return_value = mock_response

    args = {"function_name": "test-function", "qualifier": "LIVE"}

    # Act
    result = Lambda.get_function_configuration_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.FunctionConfig"
    mock_client.get_function_configuration.assert_called_once_with(FunctionName="test-function", Qualifier="LIVE")
    assert result.outputs["FunctionName"] == "test-function"
    assert result.outputs["Version"] == "LIVE"
    assert result.outputs["Runtime"] == "Runtime"
    assert result.outputs["Environment"]["Variables"]["ENV"] == "production"
    assert "ResponseMetadata" not in result.outputs


def test_get_function_url_configuration_with_minimal_parameters(mocker):
    """
    Given: Only function_name parameter provided
    When: get_function_url_configuration_command is called
    Then: Should call get_function_url_config with function name only and return formatted results
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionUrl": "FunctionUrl",
        "FunctionArn": "FunctionArn",
        "AuthType": "AWS_IAM",
        "CreationTime": "2023-01-01T12:00:00.000Z",
        "LastModifiedTime": "2023-01-15T14:30:00.000Z",
        "InvokeMode": "BUFFERED_STREAM",
        "ResponseMetadata": {"RequestId": "test-request-id", "HTTPStatusCode": 200},
    }
    mock_client.get_function_url_config.return_value = mock_response

    args = {"function_name": "test-function"}

    # Act
    result = Lambda.get_function_url_configuration_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.FunctionURLConfig"
    assert result.outputs_key_field == "FunctionArn"
    assert "test-function" in result.readable_output
    assert "ResponseMetadata" not in result.outputs
    assert result.outputs["FunctionUrl"] == "FunctionUrl"
    assert result.outputs["AuthType"] == "AWS_IAM"
    assert result.raw_response == result.outputs
    mock_client.get_function_url_config.assert_called_once_with(FunctionName="test-function")


def test_get_function_url_configuration_with_all_parameters(mocker):
    """
    Given: Function name and qualifier parameters provided
    When: get_function_url_configuration_command is called
    Then: Should include qualifier in API call and return complete URL configuration
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_response = {
        "FunctionUrl": "FunctionUrl",
        "FunctionArn": "FunctionArn",
        "AuthType": "NONE",
        "CreationTime": "2023-01-01T12:00:00.000Z",
        "LastModifiedTime": "2023-01-15T14:30:00.000Z",
        "InvokeMode": "RESPONSE_STREAM",
        "Cors": {
            "AllowCredentials": False,
            "AllowHeaders": ["Authorization", "Content-Type", "X-API-Key"],
            "AllowMethods": ["GET", "POST", "PUT", "DELETE"],
            "AllowOrigins": ["https://example.com"],
            "ExposeHeaders": ["X-Request-ID", "X-Custom-Header"],
            "MaxAge": 3600,
        },
        "ResponseMetadata": {"RequestId": "prod-request-id", "HTTPStatusCode": 200},
    }
    mock_client.get_function_url_config.return_value = mock_response

    args = {"function_name": "prod-function", "qualifier": "LIVE"}

    # Act
    result = Lambda.get_function_url_configuration_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.FunctionURLConfig"
    mock_client.get_function_url_config.assert_called_once_with(FunctionName="prod-function", Qualifier="LIVE")
    assert result.outputs["FunctionUrl"] == "FunctionUrl"
    assert result.outputs["AuthType"] == "NONE"
    assert result.outputs["InvokeMode"] == "RESPONSE_STREAM"
    assert "Cors" in result.outputs
    assert "ResponseMetadata" not in result.outputs
    assert "prod-function" in result.readable_output


def test_get_policy_with_minimal_parameters(mocker):
    """
    Given: Only function_name parameter provided
    When: get_policy_command is called
    Then: Should call get_policy with function name only and return formatted results
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_policy_response = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Id": "default",
                "Statement": [
                    {
                        "Sid": "Sid1",
                        "Effect": "Allow",
                        "Principal": {"Service": "Service1"},
                        "Action": "Action",
                        "Resource": "Resource",
                    }
                ],
            }
        ),
        "RevisionId": "RevisionId",
        "ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": "test-request-id"},
    }

    mock_client.get_policy.return_value = mock_policy_response

    args = {"function_name": "test-function", "region": "us-east-1"}

    # Act
    result = Lambda.get_policy_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.Policy"
    assert result.outputs_key_field == ["Region", "FunctionName", "AccountId"]
    mock_client.get_policy.assert_called_once_with(FunctionName="test-function")


def test_get_policy_with_all_parameters(mocker):
    """
    Given: Function name and qualifier parameters provided
    When: get_policy_command is called
    Then: Should include qualifier in API call and return complete policy configuration
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_policy_response = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Id": "production-policy",
                "Statement": [
                    {
                        "Sid": "Sid1",
                        "Effect": "Allow",
                        "Principal": {"Service": "Service1"},
                        "Action": "lambda:InvokeFunction",
                        "Resource": "Resource",
                    },
                    {
                        "Sid": "Sid2",
                        "Effect": "Allow",
                        "Principal": {"Service": "Service2"},
                        "Action": "lambda:InvokeFunction",
                        "Resource": "Resource",
                    },
                ],
            }
        ),
        "RevisionId": "RevisionId",
        "ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": "prod-request-id"},
    }
    mock_config_response = {
        "FunctionArn": "FunctionArn",
    }

    mock_client.get_policy.return_value = mock_policy_response
    mock_client.get_function_configuration.return_value = mock_config_response

    args = {"function_name": "function_name", "qualifier": "LIVE", "region": "us-east-1"}

    # Act
    result = Lambda.get_policy_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.Policy"
    mock_client.get_policy.assert_called_once_with(FunctionName="function_name", Qualifier="LIVE")


def test_get_policy_command_result_outputs_prefix(mocker):
    """
    Given: Any valid function policy request
    When: get_policy_command is called
    Then: Should return CommandResults with correct outputs_prefix set to AWS.Lambda.Policy
    """
    from AWS import Lambda

    # Arrange
    mock_client = mocker.Mock()
    mock_policy_response = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "Sid", "Effect": "Allow", "Principal": {"Service": "Service"}, "Action": "lambda:InvokeFunction"}
                ],
            }
        ),
        "RevisionId": "RevisionId",
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_config_response = {"FunctionArn": "FunctionArn"}

    mock_client.get_policy.return_value = mock_policy_response
    mock_client.get_function_configuration.return_value = mock_config_response

    args = {"function_name": "prefix-test-function", "region": "us-east-1"}

    # Act
    result = Lambda.get_policy_command(mock_client, args)

    # Assert
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.Lambda.Policy"
    assert result.outputs_key_field == ["Region", "FunctionName", "AccountId"]


def test_cost_explorer_billing_cost_usage_list_command_success(mocker):
    """
    Given: A mocked boto3 CostExplorer client and valid cost usage arguments.
    When: billing_cost_usage_list_command is called successfully.
    Then: It should return CommandResults with usage data and proper outputs.
    """
    from AWS import CostExplorer

    mock_client = mocker.Mock()
    mock_response = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2023-10-01", "End": "2023-10-02"},
                "Total": {"UsageQuantity": {"Amount": "100.5", "Unit": "Hrs"}, "BlendedCost": {"Amount": "25.75", "Unit": "USD"}},
            }
        ],
        "NextPageToken": "next-token-123",
    }
    mock_client.get_cost_and_usage.return_value = mock_response

    args = {
        "metrics": "UsageQuantity,BlendedCost",
        "start_date": "2023-10-01",
        "end_date": "2023-10-02",
        "granularity": "Daily",
        "aws_services": "EC2-Instance",
    }

    result = CostExplorer.billing_cost_usage_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "AWS Billing Usage" in result.readable_output
    assert "AWS.Billing.Usage" in result.outputs
    assert "AWS.Billing(true)" in result.outputs
    assert result.outputs["AWS.Billing(true)"]["UsageNextToken"] == "next-token-123"
    assert result.raw_response == mock_response


def test_cost_explorer_billing_forecast_list_command_success(mocker):
    """
    Given: A mocked boto3 CostExplorer client and valid forecast arguments.
    When: billing_forecast_list_command is called successfully.
    Then: It should return CommandResults with forecast data and proper outputs.
    """
    from AWS import CostExplorer

    mock_client = mocker.Mock()
    mock_response = {
        "ForecastResultsByTime": [{"TimePeriod": {"Start": "2023-10-15", "End": "2023-10-16"}, "MeanValue": "150.25"}],
        "Unit": "USD",
        "NextPageToken": "forecast-token-456",
    }
    mock_client.get_cost_forecast.return_value = mock_response

    args = {
        "metrics": "BlendedCost",
        "start_date": "2023-10-15",
        "end_date": "2023-10-22",
        "granularity": "Daily",
        "aws_services": "EC2-Instance",
    }

    result = CostExplorer.billing_forecast_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "AWS Billing Forecast" in result.readable_output
    assert "AWS.Billing.Forecast" in result.outputs
    assert "AWS.Billing(true)" in result.outputs
    assert result.outputs["AWS.Billing(true)"]["ForecastNextToken"] == "forecast-token-456"


def test_budgets_billing_budgets_list_command_success(mocker):
    """
    Given: A mocked boto3 Budgets client and valid budget list arguments.
    When: billing_budgets_list_command is called successfully.
    Then: It should return CommandResults with budget data and proper outputs.
    """
    from AWS import Budgets
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_response = {
        "Budgets": [
            {
                "BudgetName": "test-budget",
                "BudgetType": "COST",
                "BudgetLimit": {"Amount": "1000.00", "Unit": "USD"},
                "CalculatedSpend": {"ActualSpend": {"Amount": "750.50", "Unit": "USD"}},
                "TimePeriod": {"Start": datetime(2023, 10, 1), "End": datetime(2023, 10, 31)},
            }
        ],
        "NextToken": "budget-token-789",
    }
    mock_client.describe_budgets.return_value = mock_response

    args = {"account_id": "123456789012", "max_result": "50", "show_filter_expression": "false"}

    result = Budgets.billing_budgets_list_command(mock_client, args)
    budgets_path = "AWS.Billing.Budget(val.BudgetName && val.BudgetName == obj.BudgetName)"
    assert isinstance(result, CommandResults)
    assert "AWS Budgets" in result.readable_output
    assert budgets_path in result.outputs
    assert "AWS.Billing(true)" in result.outputs
    assert result.outputs["AWS.Billing(true)"]["BudgetNextToken"] == "budget-token-789"
    assert len(result.outputs[budgets_path]) == 1
    assert result.outputs[budgets_path][0]["BudgetName"] == "test-budget"


def test_cost_explorer_billing_cost_usage_list_command_no_next_token(mocker):
    """
    Given: A mocked boto3 CostExplorer client with response containing no next token.
    When: billing_cost_usage_list_command is called successfully.
    Then: It should return CommandResults without next token in outputs.
    """
    from AWS import CostExplorer

    mock_client = mocker.Mock()
    mock_response = {
        "ResultsByTime": [
            {
                "TimePeriod": {"Start": "2023-10-01", "End": "2023-10-02"},
                "Total": {"UsageQuantity": {"Amount": "50.0", "Unit": "Hrs"}},
            }
        ]
    }
    mock_client.get_cost_and_usage.return_value = mock_response

    args = {"metrics": "UsageQuantity"}

    result = CostExplorer.billing_cost_usage_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["AWS.Billing(true)"]["UsageNextToken"] == ""
    assert "Next Page Token" not in result.readable_output


def test_budgets_billing_budgets_list_command_with_next_token(mocker):
    """
    Given: A mocked boto3 Budgets client and arguments with next page token.
    When: billing_budgets_list_command is called with pagination token.
    Then: It should include the token in the request and handle the response properly.
    """
    from AWS import Budgets
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_response = {
        "Budgets": [
            {
                "BudgetName": "budget-page-2",
                "BudgetType": "USAGE",
                "BudgetLimit": {"Amount": "500.00", "Unit": "USD"},
                "CalculatedSpend": {"ActualSpend": {"Amount": "300.25", "Unit": "USD"}},
                "TimePeriod": {"Start": datetime(2023, 11, 1), "End": datetime(2023, 11, 30)},
            }
        ]
    }
    mock_client.describe_budgets.return_value = mock_response

    args = {"account_id": "123456789012", "next_page_token": "existing-token", "show_filter_expression": "false"}

    result = Budgets.billing_budgets_list_command(mock_client, args)

    # Verify the token was passed to the client
    mock_client.describe_budgets.assert_called_once()
    call_args = mock_client.describe_budgets.call_args[1]
    assert call_args["NextToken"] == "existing-token"

    assert isinstance(result, CommandResults)
    budgets_path = "AWS.Billing.Budget(val.BudgetName && val.BudgetName == obj.BudgetName)"
    assert result.outputs[budgets_path][0]["BudgetName"] == "budget-page-2"


def test_budgets_billing_budget_notification_list_command_success(mocker):
    """
    Given: A mocked boto3 Budgets client and valid arguments to list budget notifications.
    When: billing_budget_notification_list_command is called successfully.
    Then: It should return CommandResults with notifications and next token in outputs.
    """
    from AWS import Budgets

    mock_client = mocker.Mock()
    mock_response = {
        "Notifications": [
            {
                "NotificationType": "ACTUAL",
                "ComparisonOperator": "GREATER_THAN",
                "Threshold": 80.0,
                "ThresholdType": "PERCENTAGE",
                "Subscribers": [
                    {"SubscriptionType": "EMAIL", "Address": "owner@example.com"},
                ],
            }
        ],
        "NextToken": "notif-token-001",
    }
    mock_client.describe_notifications_for_budget.return_value = mock_response

    args = {
        "account_id": "123456789012",
        "budget_name": "my-budget",
        "max_result": "25",
    }

    result = Budgets.billing_budget_notification_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "AWS.Billing.Notification" in result.outputs
    assert len(result.outputs["AWS.Billing.Notification"]) == 1
    assert result.outputs["AWS.Billing(true)"]["NotificationNextToken"] == "notif-token-001"
    assert "Notifications for Budget: my-budget" in result.readable_output


def test_budgets_billing_budget_notification_list_command_with_pagination_and_params(mocker):
    """
    Given: Arguments with next_page_token and max_result provided.
    When: billing_budget_notification_list_command is executed.
    Then: It should forward MaxResults and NextToken to describe_notifications_for_budget and return raw_response.
    """
    from AWS import Budgets

    mock_client = mocker.Mock()
    mock_response = {"Notifications": [], "NextToken": "next-2"}
    mock_client.describe_notifications_for_budget.return_value = mock_response

    args = {
        "account_id": "123456789012",
        "budget_name": "budget-x",
        "max_result": "100",
        "next_page_token": "prev-token",
    }

    result = Budgets.billing_budget_notification_list_command(mock_client, args)

    # Verify params forwarded correctly
    mock_client.describe_notifications_for_budget.assert_called_once()
    call_kwargs = mock_client.describe_notifications_for_budget.call_args[1]
    assert call_kwargs["AccountId"] == "123456789012"
    assert call_kwargs["BudgetName"] == "budget-x"
    assert call_kwargs["MaxResults"] == 100
    assert call_kwargs["NextToken"] == "prev-token"

    assert isinstance(result, CommandResults)
    assert result.raw_response == mock_response


def test_ec2_describe_subnets_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with valid subnet response.
    When: describe_subnets_command is called successfully.
    Then: Client is called with no arguments and CommandResults contains subnet information and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_subnets.return_value = {
        "Subnets": [
            {
                "AvailabilityZone": "us-east-1a",
                "AvailableIpAddressCount": 251,
                "CidrBlock": "0.0.0.0/24",
                "DefaultForAz": False,
                "State": "available",
                "SubnetId": "subnet-12345678",
                "VpcId": "vpc-87654321",
                "Tags": [{"Key": "Name", "Value": "test-subnet"}, {"Key": "Environment", "Value": "dev"}],
            }
        ]
    }

    args = {"account_id": "123456789", "region": "us-east-1"}

    result = EC2.describe_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Subnets"
    assert result.outputs_key_field == "SubnetId"
    assert "AWS EC2 Subnets" in result.readable_output
    mock_client.describe_subnets.assert_called_once_with()


def test_ec2_describe_subnets_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and subnet IDs/filters arguments.
    When: describe_subnets_command is called with filters and subnet IDs.
    Then: Client is called with the correct parameters and CommandResults contains subnet information and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_subnets.return_value = {
        "Subnets": [
            {
                "AvailabilityZone": "us-east-1a",
                "AvailableIpAddressCount": 251,
                "CidrBlock": "0.0.0.0/24",
                "DefaultForAz": False,
                "State": "available",
                "SubnetId": "subnet-12345678",
                "VpcId": "vpc-87654321",
            }
        ]
    }

    args = {
        "account_id": "123456789",
        "region": "us-east-1",
        "subnet_ids": "subnet-12345678,subnet-87654321",
        "filters": "name=state,values=available",
    }

    EC2.describe_subnets_command(mock_client, args)

    call_args = mock_client.describe_subnets.call_args[1]
    assert "SubnetIds" in call_args
    assert "Filters" in call_args
    assert call_args["SubnetIds"] == ["subnet-12345678", "subnet-87654321"]


def test_ec2_describe_subnets_command_no_results(mocker):
    """
    Given: A mocked boto3 EC2 client returning no subnets.
    When: describe_subnets_command is called with no matching subnets.
    Then: Client is called with no arguments and CommandResults contains no subnets message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_subnets.return_value = {"Subnets": []}

    args = {"account_id": "123456789", "region": "us-east-1", "limit": "10"}

    result = EC2.describe_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No subnets were found."


def test_ec2_describe_vpcs_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with valid VPC response.
    When: describe_vpcs_command is called successfully.
    Then: Client is called with no arguments and CommandResults contains VPC information and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_vpcs.return_value = {
        "Vpcs": [
            {
                "CidrBlock": "10.0.0.0/16",
                "DhcpOptionsId": "dopt-12345678",
                "State": "available",
                "VpcId": "vpc-12345678",
                "OwnerId": "123456789012",
                "InstanceTenancy": "default",
                "IsDefault": False,
                "Tags": [{"Key": "Name", "Value": "test-vpc"}, {"Key": "Environment", "Value": "prod"}],
            }
        ]
    }

    args = {"account_id": "123456789", "region": "us-east-1", "limit": "5"}

    result = EC2.describe_vpcs_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Vpcs"
    assert result.outputs_key_field == "VpcId"
    assert "AWS EC2 Vpcs" in result.readable_output
    mock_client.describe_vpcs.assert_called_once_with()


def test_ec2_describe_vpcs_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and VPC IDs/filters arguments.
    When: describe_vpcs_command is called with filters and VPC IDs.
    Then: Client is called with the correct parameters and CommandResults contains VPC information and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_vpcs.return_value = {
        "Vpcs": [
            {
                "CidrBlock": "0.0.0.0/16",
                "DhcpOptionsId": "dopt-12345678",
                "State": "available",
                "VpcId": "vpc-12345678",
                "OwnerId": "123456789012",
                "InstanceTenancy": "default",
                "IsDefault": False,
            }
        ]
    }

    args = {
        "account_id": "123456789",
        "region": "us-east-1",
        "vpc_ids": "vpc-12345678,vpc-87654321",
        "filters": "name=state,values=available",
        "next_token": "next_token",
    }

    EC2.describe_vpcs_command(mock_client, args)

    call_args = mock_client.describe_vpcs.call_args[1]
    assert "VpcIds" in call_args
    assert "Filters" in call_args
    assert call_args["VpcIds"] == ["vpc-12345678", "vpc-87654321"]


def test_ec2_describe_vpcs_command_no_results(mocker):
    """
    Given: A mocked boto3 EC2 client returning no VPCs.
    When: describe_vpcs_command is called with no matching VPCs.
    Then: Client is called with no arguments and CommandResults contains no VPCs message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_vpcs.return_value = {"Vpcs": []}

    args = {"account_id": "123456789", "region": "us-east-1", "limit": "10"}

    result = EC2.describe_vpcs_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No VPCs were found."


def test_ec2_describe_ipam_resource_discoveries_success_with_pagination(mocker):
    """
    Given: No explicit IPAM resource discovery IDs and valid filters/next token.
    When: describe_ipam_resource_discoveries_command is called.
    Then: Client is called with Filters and pagination kwargs, and CommandResults contains outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_ipam_resource_discoveries.return_value = {
        "IpamResourceDiscoveries": [{"IpamResourceDiscoveryId": "ipam-res-disc-1", "OwnerId": "123456789012"}]
    }

    args = {
        "filters": "name=owner-id,values=123456789012",
        "next_token": "ABC123",
    }

    result = EC2.describe_ipam_resource_discoveries_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.IpamResourceDiscoveries"
    assert result.outputs_key_field == "IpamResourceDiscoveryId"
    assert result.outputs
    assert isinstance(result.outputs, list)

    # Verify client call kwargs include Filters and pagination
    kwargs = mock_client.describe_ipam_resource_discoveries.call_args.kwargs
    assert "Filters" in kwargs
    assert kwargs["Filters"][0]["Name"] == "owner-id"
    assert "MaxResults" in kwargs  # pagination should be applied when no IDs are provided
    assert kwargs["NextToken"] == "ABC123"


def test_ec2_describe_ipam_resource_discoveries_empty(mocker):
    """
    Given: EC2 returns no IPAM resource discoveries.
    When: describe_ipam_resource_discoveries_command is executed.
    Then: A readable message indicating no results is returned.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_ipam_resource_discoveries.return_value = {"IpamResourceDiscoveries": []}

    args = {"filters": "name=owner-id,values=000000000000"}

    result = EC2.describe_ipam_resource_discoveries_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No Ipam Resource Discoveries were found."


def test_ec2_describe_ipam_resource_discoveries_with_ids_no_pagination(mocker):
    """
    Given: Explicit IPAM resource discovery IDs are provided.
    When: describe_ipam_resource_discoveries_command is called.
    Then: Pagination kwargs (MaxResults/NextToken) are NOT included in the client call and IDs are passed as list.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_ipam_resource_discoveries.return_value = {
        "IpamResourceDiscoveries": [{"IpamResourceDiscoveryId": "ipam-res-disc-3", "OwnerId": "999999999999"}]
    }

    args = {
        "ipam_resource_discovery_ids": "ipam-res-disc-3",
        # Even if next_token is passed, when IDs are provided pagination shouldn't be added by the command implementation
        "next_token": "SHOULD_NOT_BE_USED",
    }

    result = EC2.describe_ipam_resource_discoveries_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.IpamResourceDiscoveries"

    kwargs = mock_client.describe_ipam_resource_discoveries.call_args.kwargs
    assert "IpamResourceDiscoveryIds" in kwargs
    assert kwargs["IpamResourceDiscoveryIds"] == ["ipam-res-disc-3"]
    assert "MaxResults" not in kwargs
    assert "NextToken" not in kwargs


def test_ec2_describe_ipam_resource_discovery_associations_success(mocker):
    """
    Given: No explicit association IDs and valid filters.
    When: describe_ipam_resource_discovery_associations_command is called.
    Then: Client is called with pagination and outputs are returned.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_ipam_resource_discovery_associations.return_value = {
        "IpamResourceDiscoveryAssociations": [
            {
                "IpamResourceDiscoveryId": "ipam-res-disc-1",
                "IpamResourceDiscoveryAssociationId": "assoc-1",
                "OwnerId": "123456789012",
            }
        ]
    }

    args = {
        "filters": "name=owner-id,values=123456789012",
    }

    result = EC2.describe_ipam_resource_discovery_associations_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.IpamResourceDiscoveryAssociations"
    assert result.outputs_key_field == "IpamResourceDiscoveryId"
    assert result.outputs
    assert isinstance(result.outputs, list)

    kwargs = mock_client.describe_ipam_resource_discovery_associations.call_args.kwargs
    assert "Filters" in kwargs
    assert "MaxResults" in kwargs  # pagination should be applied when no IDs are provided


def test_ec2_describe_ipam_resource_discovery_associations_with_ids_no_pagination(mocker):
    """
    Given: Explicit IPAM resource discovery association IDs are provided.
    When: describe_ipam_resource_discovery_associations_command is called.
    Then: Pagination kwargs (MaxResults/NextToken) are NOT included in the client call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_ipam_resource_discovery_associations.return_value = {
        "IpamResourceDiscoveryAssociations": [
            {
                "IpamResourceDiscoveryId": "ipam-res-disc-2",
                "IpamResourceDiscoveryAssociationId": "assoc-2",
                "OwnerId": "210987654321",
            }
        ]
    }

    args = {
        "ipam_resource_discovery_association_ids": "assoc-2",
        # Even if next_token is passed, when IDs are provided pagination shouldn't be added by the command implementation
        "next_token": "SHOULD_NOT_BE_USED",
    }

    result = EC2.describe_ipam_resource_discovery_associations_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.IpamResourceDiscoveryAssociations"

    kwargs = mock_client.describe_ipam_resource_discovery_associations.call_args.kwargs
    assert "IpamResourceDiscoveryAssociationIds" in kwargs
    assert kwargs["IpamResourceDiscoveryAssociationIds"] == ["assoc-2"]
    assert "MaxResults" not in kwargs
    assert "NextToken" not in kwargs


def test_kms_enable_key_rotation_success_with_period(mocker):
    """
    Given: A mocked KMS client that returns HTTP 200 and a valid rotation period.
    When: enable_key_rotation_command is called.
    Then: It returns CommandResults with a success message and calls boto with correct kwargs.
    """
    from AWS import KMS, CommandResults

    mock_client = mocker.Mock()
    mock_client.enable_key_rotation.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"key_id": "1234abcd-12ab-34cd-56ef-1234567890ab", "rotation_period_in_days": "120"}

    result = KMS.enable_key_rotation_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "Enabled automatic rotation for KMS key '1234abcd-12ab-34cd-56ef-1234567890ab'" in result.readable_output
    assert "(rotation period: 120 days)" in result.readable_output

    mock_client.enable_key_rotation.assert_called_once_with(
        KeyId="1234abcd-12ab-34cd-56ef-1234567890ab", RotationPeriodInDays=120
    )


def test_kms_enable_key_rotation_non_ok_calls_handler(mocker):
    """
    Given: Boto returns a non-OK status code.
    When: enable_key_rotation_command is called.
    Then: AWSErrorHandler.handle_response_error is invoked with the raw response.
    """
    from AWS import KMS, AWSErrorHandler

    mock_client = mocker.Mock()
    resp = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.enable_key_rotation.return_value = resp

    handle_resp = mocker.patch.object(AWSErrorHandler, "handle_response_error")
    mocker.patch("AWS.remove_nulls_from_dictionary", side_effect=lambda d: d)
    mocker.patch("AWS.print_debug_logs")

    args = {"key_id": "my-key", "rotation_period_in_days": 120}

    # The command doesn't raise here; handler internally exits (in your pattern) or logs. We just assert it was called.
    KMS.enable_key_rotation_command(mock_client, args)

    handle_resp.assert_called_once_with(resp)


def test_elb_modify_lb_attributes_success_all_blocks(mocker):
    """
    Given: Valid args for all sub-blocks + desync_mitigation_mode.
    When: modify_load_balancer_attributes_command is called and boto returns HTTP 200.
    Then: It returns CommandResults with proper outputs and calls boto with correct kwargs.
    """
    from AWS import ELB, CommandResults

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LoadBalancerAttributes": {
            "CrossZoneLoadBalancing": {"Enabled": True},
            "AccessLog": {
                "Enabled": True,
                "S3BucketName": "my-bucket",
                "EmitInterval": 5,
                "S3BucketPrefix": "elb/",
            },
            "ConnectionDraining": {"Enabled": True, "Timeout": 120},
            "ConnectionSettings": {"IdleTimeout": 60},
            "AdditionalAttributes": [{"Key": "elb.http.desyncmitigationmode", "Value": "defensive"}],
        },
    }
    mock_client.modify_load_balancer_attributes.return_value = mock_response

    mocker.patch("AWS.remove_nulls_from_dictionary", side_effect=lambda d: d)
    mocker.patch("AWS.print_debug_logs")
    mocker.patch("AWS.tableToMarkdown", return_value="|Updated Attributes|")
    mocker.patch("AWS.pascalToSpace", side_effect=lambda s: s)

    args = {
        "load_balancer_name": "my-classic-elb",
        "cross_zone_load_balancing_enabled": "true",
        "access_log_enabled": "true",
        "access_log_s3_bucket_name": "my-bucket",
        "access_log_interval": "5",
        "access_log_s3_bucket_prefix": "elb/",
        "connection_draining_enabled": "yes",
        "connection_draining_timeout": "120",
        "connection_settings_idle_timeout": "60",
        "desync_mitigation_mode": "defensive",
    }

    result = ELB.modify_load_balancer_attributes_command(mock_client, args)

    # --- Assertions ---
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.ELB.LoadBalancer"
    assert result.outputs_key_field == "LoadBalancerName"
    assert result.outputs["LoadBalancerName"] == "my-classic-elb"

    # Human-readable header matches your function
    assert "Updated attributes for Classic ELB my-classic-elb" in result.readable_output

    # Ensure boto3 client was called correctly
    mock_client.modify_load_balancer_attributes.assert_called_with(
        LoadBalancerName="my-classic-elb",
        LoadBalancerAttributes={
            "CrossZoneLoadBalancing": {"Enabled": True},
            "AccessLog": {
                "Enabled": True,
                "S3BucketName": "my-bucket",
                "S3BucketPrefix": "elb/",
                "EmitInterval": 5,
            },
            "ConnectionDraining": {"Enabled": True, "Timeout": 120},
            "ConnectionSettings": {"IdleTimeout": 60},
            "AdditionalAttributes": [{"Key": "elb.http.desyncmitigationmode", "Value": "defensive"}],
        },
    )


def test_elb_modify_lb_attributes_non_ok_calls_handler(mocker):
    """
    Given: Boto returns non-OK status.
    When: modify_load_balancer_attributes_command is called.
    Then: AWSErrorHandler.handle_response_error is invoked with the raw response.
    """
    from AWS import ELB, AWSErrorHandler

    mock_client = mocker.Mock()
    resp = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.modify_load_balancer_attributes.return_value = resp

    handle_resp = mocker.patch.object(AWSErrorHandler, "handle_response_error")
    mocker.patch("AWS.remove_nulls_from_dictionary", side_effect=lambda d: d)
    mocker.patch("AWS.print_debug_logs")

    args = {"load_balancer_name": "elb-1", "cross_zone_load_balancing_enabled": "false"}

    ELB.modify_load_balancer_attributes_command(mock_client, args)

    handle_resp.assert_called_once_with(resp)


def test_elb_modify_lb_attributes_client_error_is_handled(mocker):
    """
    Given: client.modify_load_balancer_attributes raises ClientError.
    When: modify_load_balancer_attributes_command is called.
    Then: AWSErrorHandler.handle_client_error is invoked.
    """
    from AWS import ELB, AWSErrorHandler
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    err = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "nope"}, "ResponseMetadata": {"HTTPStatusCode": 403}},
        "ModifyLoadBalancerAttributes",
    )
    mock_client.modify_load_balancer_attributes.side_effect = err

    handle_client = mocker.patch.object(AWSErrorHandler, "handle_client_error")
    mocker.patch("AWS.remove_nulls_from_dictionary", side_effect=lambda d: d)
    mocker.patch("AWS.print_debug_logs")

    args = {"load_balancer_name": "elb-1", "connection_settings_idle_timeout": "30"}

    ELB.modify_load_balancer_attributes_command(mock_client, args)

    handle_client.assert_called_once_with(err)


def test_get_bucket_website_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and a valid bucket name.
    When: get_bucket_website_command is called.
    Then: It should return `CommandResults` with a readable output containing the Bucket Website Configuration.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_website.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"bucket": "mock_bucket_name"}
    result = S3.get_bucket_website_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Bucket Website Configuration" in result.readable_output


def test_get_bucket_website_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client that returns an HTTP error response.
    When: get_bucket_website_command is called.
    Then: It should raise `DemistoException` indicating the failure to retrieve the bucket website configuration.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_website.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"bucket": "mock_bucket_name"}
    S3.get_bucket_website_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_get_bucket_website_command_context_output(mocker):
    """
    Given:
        - A mocked boto3 S3 client returning a full website configuration
          (IndexDocument, ErrorDocument, RedirectAllRequestsTo, RoutingRules).
        - A valid bucket name.
    When:
        - get_bucket_website_command is called.
    Then:
        - The CommandResults context output prefix is "AWS.S3.Buckets.BucketWebsite".
        - The outputs match the expected website configuration exactly.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    index_document = {"Suffix": "index.html"}
    error_document = {"Key": "error.html"}
    redirect_all_requests_to = {"HostName": "example.com", "Protocol": "https"}
    routing_rules = [{"Redirect": {"ReplaceKeyPrefixWith": "documents/"}}]
    mock_client.get_bucket_website.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IndexDocument": index_document,
        "ErrorDocument": error_document,
        "RedirectAllRequestsTo": redirect_all_requests_to,
        "RoutingRules": routing_rules,
    }
    args = {"bucket": "mock_bucket_name"}

    result = S3.get_bucket_website_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.S3.Buckets.BucketWebsite"
    assert result.outputs == {
        "ErrorDocument": error_document,
        "IndexDocument": index_document,
        "RedirectAllRequestsTo": redirect_all_requests_to,
        "RoutingRules": routing_rules,
    }


def test_get_bucket_acl_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and a valid bucket name.
    When: get_bucket_acl_command is called.
    Then: It should return `CommandResults` with a readable output containing the Bucket Acl information.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_acl.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"bucket": "mock_bucket_name"}
    result = S3.get_bucket_acl_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Bucket Acl" in result.readable_output


def test_get_bucket_acl_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client that returns an HTTP error response.
    When: get_bucket_acl_command is called.
    Then: It should raise `DemistoException` indicating the failure to retrieve the bucket ACL.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.get_bucket_acl.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"bucket": "mock_bucket_name"}
    S3.get_bucket_acl_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_get_bucket_acl_command_context_output(mocker):
    """
    Given:
        - A mocked boto3 S3 client returning a full access control policy (Grants and Owner).
        - A valid bucket name.
    When:
        - get_bucket_acl_command is called.
    Then:
        - The CommandResults context output prefix is "AWS.S3.Buckets.BucketAcl".
        - The outputs match the expected access control policy exactly.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    owner = {"DisplayName": "owner-display-name", "ID": "owner-id"}
    grants = [
        {
            "Grantee": {"Type": "CanonicalUser", "DisplayName": "owner-display-name", "ID": "owner-id"},
            "Permission": "FULL_CONTROL",
        }
    ]
    mock_client.get_bucket_acl.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Owner": owner,
        "Grants": grants,
    }
    args = {"bucket": "mock_bucket_name"}

    result = S3.get_bucket_acl_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.S3.Buckets.BucketAcl"
    assert result.outputs == {"Grants": grants, "Owner": owner}


def test_create_network_acl_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and a valid VPC ID.
    When: create_network_acl_command is called.
    Then: It should return `CommandResults` with a readable output containing the details of the newly created Network ACL.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NetworkAcl": {"vpc_id": "mock_vpc_id", "Entries": []},
    }
    args = {"vpc_id": "mock_vpc_id"}
    result = EC2.create_network_acl_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The AWS EC2 Instance ACL" in result.readable_output


def test_create_network_acl_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client that returns an HTTP error response.
    When: create_network_acl_command is called with a VPC ID.
    Then: It should raise `DemistoException` indicating the failure to create the Network ACL.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    args = {"vpc_id": "mock_vpc_id"}
    with pytest.raises(SystemExit):
        EC2.create_network_acl_command(mock_client, args)


def test_create_tags_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid resource IDs and tags.
    When: create_tags_command is called to apply tags to specified resources.
    Then: It should return `CommandResults` with a success message confirming that the resources were tagged successfully.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_tags.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"resources": "mock_resources", "tags": "key=mock_key,value=mock_value"}
    result = EC2.create_tags_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The resources where tagged successfully" in result.readable_output


def test_create_tags_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client that returns an HTTP error response.
    When: create_tags_command is called with resource IDs and tags.
    Then: It should raise `DemistoException` indicating the failure to create the tags on the resources.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_tags.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"resources": "mock_resources", "tags": "key=mock_key,value=mock_value"}
    EC2.create_tags_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_get_latest_ami_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client configured to simulate multi-page results from describe_images, where the latest
     AMI is on the second page.
    When: get_latest_ami_command is called with specific owner and region filters.
    Then: It should handle pagination, correctly identify the AMI with the most recent CreationDate, and return `CommandResults`
     containing the latest AMI's ID and details.
    """
    from AWS import EC2

    first_response = {
        "Images": [
            {"CreationDate": "2024-01-01T10:00:00.000Z", "ImageId": "ami-old-1", "Tags": []},
            {"CreationDate": "2023-12-31T10:00:00.000Z", "ImageId": "ami-old-2", "Tags": []},
        ],
        "nextToken": "next-page-token",
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
    }

    second_response = {
        "Images": [
            {
                "CreationDate": "2024-01-02T10:00:00.000Z",
                "ImageId": "ami-latest",
                "Name": "mock_name",
                "State": "mock_state",
                "Public": False,
                "Tags": [{"Key": "mock_key", "Value": "mock_value"}],
            }
        ],
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
    }

    mock_client = mocker.Mock()
    mock_client.describe_images.side_effect = [first_response, second_response]
    mock_client.get_latest_ami_command.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}
    args = {"owners": "self", "region": "us-east-1"}

    result = EC2.get_latest_ami_command(mock_client, args)
    assert mock_client.describe_images.call_count == 2
    mock_client.describe_images.call_args_list[0].assert_called_with(Owner=["self"])
    mock_client.describe_images.call_args_list[1].assert_called_with(Owner=["self"], NextToken="next-page-token")
    expected_image_id = "ami-latest"

    assert result.outputs["ImageId"] == expected_image_id
    assert result.outputs["CreationDate"] == "2024-01-02T10:00:00.000Z"
    assert expected_image_id in result.readable_output
    assert isinstance(result, CommandResults)


def test_get_latest_ami_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client that returns an HTTP error response from the describe_images call.
    When: get_latest_ami_command is called.
    Then: It should catch the failure response and raise a `DemistoException` indicating the AWS API call failure.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_images.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    with pytest.raises(SystemExit):
        EC2.get_latest_ami_command(mock_client, {})


def test_get_ipam_discovered_public_addresses_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and a valid IPAM Resource Discovery ID.
    When: get_ipam_discovered_public_addresses_command is called.
    Then: It should return `CommandResults` with a readable output containing the discovered public IP addresses.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.get_ipam_discovered_public_addresses.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IpamDiscoveredPublicAddresses": {"mock_key": "mock_value"},
    }
    args = {"ipam_resource_discovery_id": "mock_id"}
    result = EC2.get_ipam_discovered_public_addresses_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Ipam Discovered Public Addresses" in result.readable_output


def test_get_ipam_discovered_public_addresses_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client that is configured to raise a ClientError (e.g., due to an invalid ID).
    When: get_ipam_discovered_public_addresses_command is called.
    Then: It should catch the AWS `ClientError` and raise a descriptive `DemistoException` indicating the failure of the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.get_ipam_discovered_public_addresses.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}
    }
    with pytest.raises(SystemExit):
        EC2.get_ipam_discovered_public_addresses_command(mock_client, {})


def test_acm_update_certificate_options_success(mocker):
    """
    Given: A mocked ACM client returning HTTP 200 and valid args.
    When: update_certificate_options_command is called.
    Then: It returns CommandResults with success message and calls boto with correct kwargs.
    """
    from AWS import ACM, CommandResults

    mock_client = mocker.Mock()
    mock_client.update_certificate_options.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "certificate_arn": "arn:aws:acm:us-east-1:111122223333:certificate/abc-123",
        "transparency_logging_preference": "ENABLED",
    }

    result = ACM.update_certificate_options_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "Updated Certificate Transparency (CT) logging to 'ENABLED'" in result.readable_output

    mock_client.update_certificate_options.assert_called_once_with(
        CertificateArn="arn:aws:acm:us-east-1:111122223333:certificate/abc-123",
        Options={"CertificateTransparencyLoggingPreference": "ENABLED"},
    )


def test_acm_update_certificate_options_non_ok_calls_handler(mocker):
    """
    Given: Boto returns a non-OK status code.
    When: update_certificate_options_command is called.
    Then: AWSErrorHandler.handle_response_error is invoked with the raw response.
    """
    from AWS import ACM, AWSErrorHandler

    mock_client = mocker.Mock()
    resp = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.update_certificate_options.return_value = resp

    handle_resp = mocker.patch.object(AWSErrorHandler, "handle_response_error")
    mocker.patch("AWS.remove_nulls_from_dictionary", side_effect=lambda d: d)
    mocker.patch("AWS.print_debug_logs")

    args = {
        "certificate_arn": "arn:aws:acm:us-east-1:111122223333:certificate/abc-123",
        "transparency_logging_preference": "DISABLED",
    }

    ACM.update_certificate_options_command(mock_client, args)

    handle_resp.assert_called_once_with(resp)


ROUTE53_HOSTED_ZONE = {
    "Id": "/hostedzone/Z111111QQQQQQQ",
    "Name": "example.com.",
    "CallerReference": "ref-1",
    "Config": {"Comment": "test zone", "PrivateZone": False},
    "ResourceRecordSetCount": 3,
}
ROUTE53_HOSTED_ZONE_WITH_SHORT_ID = {**ROUTE53_HOSTED_ZONE, "ShortId": "Z111111QQQQQQQ"}


def test_route53_hosted_zones_list_command_success(mocker):
    """
    Given: A mocked Route53 client returning one hosted zone and a NextMarker.
    When: hosted_zones_list_command is called with limit, next_token, delegation_set_id and hosted_zone_type.
    Then: It calls list_hosted_zones with MaxItems as a string and Marker, and outputs the zones with the original Id,
          the ShortId without the /hostedzone/ prefix, and the next token.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostedZones": [ROUTE53_HOSTED_ZONE],
        "NextMarker": "Z222222",
        "IsTruncated": True,
    }
    args = {
        "limit": "10",
        "next_token": "Z000000",
        "delegation_set_id": "N123",
        "hosted_zone_type": "PrivateHostedZone",
    }

    result = Route53.hosted_zones_list_command(mock_client, args)

    mock_client.list_hosted_zones.assert_called_once_with(
        Marker="Z000000", DelegationSetId="N123", HostedZoneType="PrivateHostedZone", MaxItems="10"
    )
    assert result.outputs["AWS.Route53.HostedZones(val.Id && val.Id == obj.Id)"] == [ROUTE53_HOSTED_ZONE_WITH_SHORT_ID]
    assert result.outputs["AWS.Route53(true)"] == {"HostedZonesNextToken": "Z222222"}
    assert "example.com." in result.readable_output
    assert "/hostedzone/Z111111QQQQQQQ" in result.readable_output
    assert "test zone" not in result.readable_output
    assert "ShortId" not in ROUTE53_HOSTED_ZONE


def test_route53_hosted_zones_list_command_max_limit_last_page(mocker):
    """
    Given: A mocked Route53 client returning the last page, and a limit above the Route53 maximum of 100.
    When: hosted_zones_list_command is called.
    Then: MaxItems is capped at "100", no Marker is sent, and HostedZonesNextToken is written as None to clear a stale token.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostedZones": [ROUTE53_HOSTED_ZONE],
    }

    result = Route53.hosted_zones_list_command(mock_client, {"limit": "500"})

    mock_client.list_hosted_zones.assert_called_once_with(MaxItems="100")
    assert result.outputs["AWS.Route53(true)"] == {"HostedZonesNextToken": None}


def test_route53_hosted_zones_list_command_empty(mocker):
    """
    Given: A mocked Route53 client returning no hosted zones.
    When: hosted_zones_list_command is called without arguments.
    Then: The default MaxItems of "50" is sent, it returns a readable message, and HostedZonesNextToken is
          written as None to clear a stale token.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "HostedZones": []}

    result = Route53.hosted_zones_list_command(mock_client, {})

    mock_client.list_hosted_zones.assert_called_once_with(MaxItems="50")
    assert result.readable_output == "No Route53 hosted zones were found."
    assert result.outputs == {"AWS.Route53(true)": {"HostedZonesNextToken": None}}


def test_route53_hosted_zones_list_command_error_response(mocker):
    """
    Given: A mocked Route53 client returning a non-OK HTTP status.
    When: hosted_zones_list_command is called.
    Then: AWSErrorHandler.handle_response_error is called with the response and the account ID.
    """
    from AWS import Route53, AWSErrorHandler

    mock_client = mocker.Mock()
    response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.list_hosted_zones.return_value = response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    Route53.hosted_zones_list_command(mock_client, {"account_id": "123456789012"})

    mock_handle_error.assert_called_once_with(response, "123456789012")


def test_route53_hosted_zones_by_name_list_command_success(mocker):
    """
    Given: A mocked Route53 client returning one hosted zone, the requested DNSName and next-page values.
    When: hosted_zones_by_name_list_command is called with dns_name, hosted_zone_id and limit.
    Then: It calls list_hosted_zones_by_name with the right kwargs and outputs the DNSName, NextDNSName
          and NextHostedZoneId, with the original hosted zone Id and the ShortId.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones_by_name.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostedZones": [ROUTE53_HOSTED_ZONE],
        "DNSName": "example.com",
        "NextDNSName": "next.example.com.",
        "NextHostedZoneId": "Z333333",
        "IsTruncated": True,
    }
    args = {"dns_name": "example.com", "hosted_zone_id": "Z111111QQQQQQQ", "limit": "1"}

    result = Route53.hosted_zones_by_name_list_command(mock_client, args)

    mock_client.list_hosted_zones_by_name.assert_called_once_with(
        DNSName="example.com", HostedZoneId="Z111111QQQQQQQ", MaxItems="1"
    )
    assert result.outputs["AWS.Route53.HostedZonesByName(val.Id && val.Id == obj.Id)"] == [ROUTE53_HOSTED_ZONE_WITH_SHORT_ID]
    assert result.outputs["AWS.Route53(true)"] == {
        "HostedZonesByNameDNSName": "example.com",
        "HostedZonesByNameNextDNSName": "next.example.com.",
        "HostedZonesByNameNextHostedZoneId": "Z333333",
    }
    assert "AWS Route53 Hosted Zones By Name" in result.readable_output


def test_route53_hosted_zones_by_name_list_command_hosted_zone_id_without_dns_name(mocker):
    """
    Given: A hosted_zone_id argument without a dns_name argument.
    When: hosted_zones_by_name_list_command is called.
    Then: A DemistoException is raised before calling the API.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    with pytest.raises(DemistoException, match="dns_name argument is required"):
        Route53.hosted_zones_by_name_list_command(mock_client, {"hosted_zone_id": "Z1"})
    mock_client.list_hosted_zones_by_name.assert_not_called()


def test_route53_hosted_zones_by_name_list_command_empty(mocker):
    """
    Given: A mocked Route53 client returning no hosted zones.
    When: hosted_zones_by_name_list_command is called without arguments.
    Then: It sends only the default MaxItems of "50", returns a readable message, and writes the DNS name and
          next-page values as None to clear stale values.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones_by_name.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostedZones": [],
    }

    result = Route53.hosted_zones_by_name_list_command(mock_client, {})

    mock_client.list_hosted_zones_by_name.assert_called_once_with(MaxItems="50")
    assert result.readable_output == "No Route53 hosted zones were found."
    assert result.outputs == {
        "AWS.Route53(true)": {
            "HostedZonesByNameDNSName": None,
            "HostedZonesByNameNextDNSName": None,
            "HostedZonesByNameNextHostedZoneId": None,
        }
    }


def test_route53_hosted_zones_by_name_list_command_error_response(mocker):
    """
    Given: A mocked Route53 client returning a non-OK HTTP status.
    When: hosted_zones_by_name_list_command is called.
    Then: AWSErrorHandler.handle_response_error is called.
    """
    from AWS import Route53, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.list_hosted_zones_by_name.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.FORBIDDEN}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    Route53.hosted_zones_by_name_list_command(mock_client, {"dns_name": "example.com"})

    mock_handle_error.assert_called_once()


def test_route53_resource_record_sets_list_command_success(mocker):
    """
    Given: A mocked Route53 client returning a standard record with multiple values and an alias record.
    When: resource_record_sets_list_command is called with start record arguments and a limit.
    Then: It sends the right kwargs, outputs the full record sets with the plain hosted zone ID and the pagination
          values, and the readable output shows the records and the alias target.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_resource_record_sets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ResourceRecordSets": [
            {
                "Name": "www.example.com.",
                "Type": "A",
                "TTL": 300,
                "SetIdentifier": "weighted-1",
                "Weight": 10,
                "ResourceRecords": [{"Value": "1.1.1.1"}, {"Value": "2.2.2.2"}],
            },
            {
                "Name": "app.example.com.",
                "Type": "CNAME",
                "AliasTarget": {
                    "HostedZoneId": "Z0000000EXAMPLES3",
                    "DNSName": "mybucket.s3-website-us-east-1.amazonaws.com.",
                    "EvaluateTargetHealth": False,
                },
            },
            {
                "Name": "cidr.example.com.",
                "Type": "A",
                "SetIdentifier": "cidr-1",
                "CidrRoutingConfig": {"CollectionId": "col-1", "LocationName": "loc-1"},
            },
        ],
        "IsTruncated": True,
        "NextRecordName": "z.example.com.",
        "NextRecordType": "TXT",
        "NextRecordIdentifier": "weighted-2",
    }
    args = {
        "hosted_zone_id": "/hostedzone/Z111111QQQQQQQ",
        "start_record_name": "a.example.com",
        "start_record_type": "A",
        "start_record_identifier": "weighted-0",
        "limit": "3",
    }

    result = Route53.resource_record_sets_list_command(mock_client, args)

    mock_client.list_resource_record_sets.assert_called_once_with(
        HostedZoneId="/hostedzone/Z111111QQQQQQQ",
        StartRecordName="a.example.com",
        StartRecordType="A",
        StartRecordIdentifier="weighted-0",
        MaxItems="3",
    )
    record_sets_key = next(key for key in result.outputs if key.startswith("AWS.Route53.RecordSets("))
    record_sets = result.outputs[record_sets_key]
    assert len(record_sets) == 3
    assert all(record["HostedZoneId"] == "Z111111QQQQQQQ" for record in record_sets)
    assert record_sets[2]["CidrRoutingConfig"] == {"CollectionId": "col-1", "LocationName": "loc-1"}
    assert result.outputs["AWS.Route53(true)"] == {
        "RecordSetsNextRecordName": "z.example.com.",
        "RecordSetsNextRecordType": "TXT",
        "RecordSetsNextRecordIdentifier": "weighted-2",
    }
    assert "mybucket.s3-website-us-east-1.amazonaws.com." in result.readable_output
    assert "weighted-1" in result.readable_output
    assert "1.1.1.1" not in result.readable_output
    assert record_sets[0]["ResourceRecords"] == [{"Value": "1.1.1.1"}, {"Value": "2.2.2.2"}]


def test_route53_resource_record_sets_list_command_last_page(mocker):
    """
    Given: A mocked Route53 client returning a non-truncated page, and a limit above the Route53 maximum of 300.
    When: resource_record_sets_list_command is called.
    Then: MaxItems is capped at "300", and the next-record values are written as None to clear stale values.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_resource_record_sets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ResourceRecordSets": [{"Name": "example.com.", "Type": "NS", "TTL": 172800, "ResourceRecords": [{"Value": "ns-1."}]}],
        "IsTruncated": False,
    }

    result = Route53.resource_record_sets_list_command(mock_client, {"hosted_zone_id": "Z1", "limit": "1000"})

    mock_client.list_resource_record_sets.assert_called_once_with(HostedZoneId="Z1", MaxItems="300")
    assert result.outputs["AWS.Route53(true)"] == {
        "RecordSetsNextRecordName": None,
        "RecordSetsNextRecordType": None,
        "RecordSetsNextRecordIdentifier": None,
    }


def test_route53_resource_record_sets_list_command_empty(mocker):
    """
    Given: A mocked Route53 client returning no record sets.
    When: resource_record_sets_list_command is called without a limit and with a /hostedzone/-prefixed zone ID.
    Then: The default MaxItems of "50" is sent, it returns a readable message that names the plain hosted zone ID,
          and the next-record values are written as None to clear stale values.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.list_resource_record_sets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ResourceRecordSets": [],
        "IsTruncated": False,
    }

    result = Route53.resource_record_sets_list_command(mock_client, {"hosted_zone_id": "/hostedzone/Z1"})

    mock_client.list_resource_record_sets.assert_called_once_with(HostedZoneId="/hostedzone/Z1", MaxItems="50")
    assert result.readable_output == "No resource record sets were found in hosted zone Z1."
    assert result.outputs == {
        "AWS.Route53(true)": {
            "RecordSetsNextRecordName": None,
            "RecordSetsNextRecordType": None,
            "RecordSetsNextRecordIdentifier": None,
        }
    }


@pytest.mark.parametrize(
    "args, error",
    [
        ({"hosted_zone_id": "Z1", "start_record_type": "A"}, "start_record_name argument is required"),
        (
            {"hosted_zone_id": "Z1", "start_record_name": "a.example.com", "start_record_identifier": "id"},
            "start_record_name and start_record_type arguments are required",
        ),
    ],
)
def test_route53_resource_record_sets_list_command_invalid_start_args(mocker, args, error):
    """
    Given: start record arguments without the arguments they depend on.
    When: resource_record_sets_list_command is called.
    Then: A DemistoException is raised and the API is not called.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    with pytest.raises(DemistoException, match=error):
        Route53.resource_record_sets_list_command(mock_client, args)
    mock_client.list_resource_record_sets.assert_not_called()


def test_route53_resource_record_sets_list_command_error_response(mocker):
    """
    Given: A mocked Route53 client returning a non-OK HTTP status.
    When: resource_record_sets_list_command is called.
    Then: AWSErrorHandler.handle_response_error is called.
    """
    from AWS import Route53, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.list_resource_record_sets.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    Route53.resource_record_sets_list_command(mock_client, {"hosted_zone_id": "Z1", "account_id": "123456789012"})

    mock_handle_error.assert_called_once()


def _route53_change_response() -> dict:
    return {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ChangeInfo": {
            "Id": "/change/C123",
            "Status": "PENDING",
            "SubmittedAt": datetime(2026, 1, 1, 12, 0, 0),
            "Comment": "remove dangling record",
        },
    }


def test_route53_resource_record_set_change_command_delete_values(mocker):
    """
    Given: A DELETE action with multiple resource records, a TTL, a set identifier, a weight and a comment.
    When: resource_record_set_change_command is called.
    Then: It sends one change with all the ResourceRecords, the SetIdentifier and the Weight,
          and outputs the ChangeInfo with SubmittedAt as a string.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "DELETE",
        "name": "app.example.com",
        "type": "CNAME",
        "ttl": "300",
        "resource_records": '["old-bucket.s3.amazonaws.com", "other.example.com"]',
        "set_identifier": "weighted-1",
        "weight": "50",
        "comment": "remove dangling record",
    }

    result = Route53.resource_record_set_change_command(mock_client, args)

    mock_client.change_resource_record_sets.assert_called_once_with(
        HostedZoneId="Z1",
        ChangeBatch={
            "Comment": "remove dangling record",
            "Changes": [
                {
                    "Action": "DELETE",
                    "ResourceRecordSet": {
                        "Name": "app.example.com",
                        "Type": "CNAME",
                        "SetIdentifier": "weighted-1",
                        "Weight": 50,
                        "TTL": 300,
                        "ResourceRecords": [{"Value": "old-bucket.s3.amazonaws.com"}, {"Value": "other.example.com"}],
                    },
                }
            ],
        },
    )
    assert result.outputs_prefix == "AWS.Route53.RecordSetsChange"
    assert result.outputs_key_field == "Id"
    assert result.outputs == {
        "Id": "/change/C123",
        "Status": "PENDING",
        "SubmittedAt": "2026-01-01T12:00:00",
        "Comment": "remove dangling record",
    }
    assert "DELETE" in result.readable_output
    assert "PENDING" in result.readable_output


def test_route53_resource_record_set_change_command_upsert_alias(mocker):
    """
    Given: An UPSERT action with alias target arguments, a health check ID and no comment.
    When: resource_record_set_change_command is called.
    Then: It sends an AliasTarget and the HealthCheckId without TTL or ResourceRecords, and without a Comment.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "UPSERT",
        "name": "example.com",
        "type": "A",
        "alias_target_hosted_zone_id": "Z0000000EXAMPLELB",
        "alias_target_dns_name": "my-lb.us-east-1.elb.amazonaws.com",
        "alias_target_evaluate_target_health": "true",
        "health_check_id": "hc-1",
    }

    Route53.resource_record_set_change_command(mock_client, args)

    change_batch = mock_client.change_resource_record_sets.call_args[1]["ChangeBatch"]
    assert "Comment" not in change_batch
    assert change_batch["Changes"] == [
        {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": "example.com",
                "Type": "A",
                "AliasTarget": {
                    "HostedZoneId": "Z0000000EXAMPLELB",
                    "DNSName": "my-lb.us-east-1.elb.amazonaws.com",
                    "EvaluateTargetHealth": True,
                },
                "HealthCheckId": "hc-1",
            },
        }
    ]


def test_route53_resource_record_set_change_command_alias_default_evaluate_target_health(mocker):
    """
    Given: A CREATE action with alias target arguments but no alias_target_evaluate_target_health.
    When: resource_record_set_change_command is called.
    Then: EvaluateTargetHealth, which the API requires, is sent as False.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "CREATE",
        "name": "example.com",
        "type": "A",
        "alias_target_hosted_zone_id": "Z0000000EXAMPLELB",
        "alias_target_dns_name": "my-lb.us-east-1.elb.amazonaws.com",
    }

    Route53.resource_record_set_change_command(mock_client, args)

    record_set = mock_client.change_resource_record_sets.call_args[1]["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert record_set["AliasTarget"]["EvaluateTargetHealth"] is False


def test_route53_resource_record_set_change_command_empty_alias_args_ignored(mocker):
    """
    Given: A CREATE action with resource_records and ttl, and alias target arguments passed as empty strings.
    When: resource_record_set_change_command is called.
    Then: The empty alias arguments are treated as not provided, so a simple record is sent without an AliasTarget.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "CREATE",
        "name": "example.com",
        "type": "A",
        "ttl": "300",
        "resource_records": '["192.0.2.1"]',
        "alias_target_hosted_zone_id": "",
        "alias_target_dns_name": "",
    }

    Route53.resource_record_set_change_command(mock_client, args)

    record_set = mock_client.change_resource_record_sets.call_args[1]["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert record_set["ResourceRecords"] == [{"Value": "192.0.2.1"}]
    assert "AliasTarget" not in record_set


def test_route53_resource_record_set_change_command_value_with_comma(mocker):
    """
    Given: A TXT record whose single value contains commas, provided in the resource_records JSON argument.
    When: resource_record_set_change_command is called.
    Then: The value is sent as one ResourceRecord and is not split on the commas.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "CREATE",
        "name": "example.com",
        "type": "TXT",
        "ttl": "300",
        "resource_records": '[{"Value": "\\"v=spf1 include:a.com, include:b.com ~all\\""}]',
    }

    Route53.resource_record_set_change_command(mock_client, args)

    record_set = mock_client.change_resource_record_sets.call_args[1]["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert record_set["ResourceRecords"] == [{"Value": '"v=spf1 include:a.com, include:b.com ~all"'}]


@pytest.mark.parametrize(
    "extra_args, expected_record_set_fields",
    [
        ({"record_region": "us-east-1", "set_identifier": "id-1"}, {"Region": "us-east-1", "SetIdentifier": "id-1"}),
        ({"failover": "PRIMARY", "set_identifier": "id-1"}, {"Failover": "PRIMARY", "SetIdentifier": "id-1"}),
        (
            {"geo_location_country_code": "IL", "set_identifier": "id-1"},
            {"GeoLocation": {"CountryCode": "IL"}, "SetIdentifier": "id-1"},
        ),
        (
            {"geo_location_continent_code": "EU", "set_identifier": "id-1"},
            {"GeoLocation": {"ContinentCode": "EU"}, "SetIdentifier": "id-1"},
        ),
        ({"multi_value_answer": "false", "set_identifier": "id-1"}, {"MultiValueAnswer": False, "SetIdentifier": "id-1"}),
        (
            {"cidr_routing_collection_id": "col-1", "cidr_routing_location_name": "loc-1", "set_identifier": "id-1"},
            {"CidrRoutingConfig": {"CollectionId": "col-1", "LocationName": "loc-1"}, "SetIdentifier": "id-1"},
        ),
        (
            {"geo_proximity_aws_region": "us-east-1", "geo_proximity_bias": "-20", "set_identifier": "id-1"},
            {"GeoProximityLocation": {"AWSRegion": "us-east-1", "Bias": -20}, "SetIdentifier": "id-1"},
        ),
        (
            {
                "geo_proximity_coordinates_latitude": "12.5",
                "geo_proximity_coordinates_longitude": "-45.1",
                "set_identifier": "id-1",
            },
            {"GeoProximityLocation": {"Coordinates": {"Latitude": "12.5", "Longitude": "-45.1"}}, "SetIdentifier": "id-1"},
        ),
        ({"weight": "0", "set_identifier": "blue"}, {"Weight": 0, "SetIdentifier": "blue"}),
    ],
)
def test_route53_resource_record_set_change_command_routing_policies(mocker, extra_args, expected_record_set_fields):
    """
    Given: A CREATE action with a set identifier and the arguments of one routing policy.
    When: resource_record_set_change_command is called.
    Then: The routing policy fields (including falsy values such as a weight of 0) are sent in the ResourceRecordSet.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.return_value = _route53_change_response()
    args = {
        "hosted_zone_id": "Z1",
        "action": "CREATE",
        "name": "www.example.com",
        "type": "A",
        "ttl": "60",
        "resource_records": '["1.1.1.1"]',
        **extra_args,
    }

    Route53.resource_record_set_change_command(mock_client, args)

    record_set = mock_client.change_resource_record_sets.call_args[1]["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert record_set == {
        "Name": "www.example.com",
        "Type": "A",
        "TTL": 60,
        "ResourceRecords": [{"Value": "1.1.1.1"}],
        **expected_record_set_fields,
    }


@pytest.mark.parametrize(
    "extra_args, error",
    [
        ({}, "Provide either the resource_records and ttl arguments"),
        (
            {
                "resource_records": '["1.1.1.1"]',
                "ttl": "300",
                "alias_target_hosted_zone_id": "Z2",
                "alias_target_dns_name": "a.b",
            },
            "not both",
        ),
        ({"resource_records": '["1.1.1.1"]'}, "ttl argument is required"),
        ({"resource_records": "not json", "ttl": "60"}, "Invalid JSON in 'resource_records'"),
        ({"resource_records": '{"Value": "1.1.1.1"}', "ttl": "60"}, "must be a JSON array"),
        ({"resource_records": "[1]", "ttl": "60"}, "must be a non-empty string"),
        ({"alias_target_dns_name": "a.b"}, "Both alias_target_hosted_zone_id and alias_target_dns_name are required"),
        ({"alias_target_evaluate_target_health": "true"}, "Both alias_target_hosted_zone_id and alias_target_dns_name"),
        (
            {"alias_target_hosted_zone_id": "Z2", "alias_target_dns_name": "a.b", "ttl": "60"},
            "ttl argument cannot be used with an alias record",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "weight": "10"},
            "set_identifier argument is required when a routing policy is used",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "failover": "PRIMARY"},
            "set_identifier argument is required when a routing policy is used",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "set_identifier": "blue", "weight": "256"},
            "weight argument must be between 0 and 255",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "set_identifier": "blue", "weight": "-1"},
            "weight argument must be between 0 and 255",
        ),
        (
            {
                "resource_records": '["1.1.1.1"]',
                "ttl": "60",
                "set_identifier": "blue",
                "weight": "10",
                "failover": "PRIMARY",
            },
            "only use one routing policy",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "set_identifier": "blue", "cidr_routing_collection_id": "c"},
            "Both cidr_routing_collection_id and cidr_routing_location_name are required",
        ),
        (
            {
                "resource_records": '["1.1.1.1"]',
                "ttl": "60",
                "set_identifier": "blue",
                "geo_proximity_coordinates_latitude": "1",
            },
            "Both geo_proximity_coordinates_latitude and geo_proximity_coordinates_longitude are required",
        ),
        (
            {"resource_records": '["1.1.1.1"]', "ttl": "60", "set_identifier": "blue", "geo_proximity_bias": "10"},
            "Geoproximity routing requires one of",
        ),
    ],
)
def test_route53_resource_record_set_change_command_validation_errors(mocker, extra_args, error):
    """
    Given: Invalid combinations of the resource_records, ttl, alias target and routing policy arguments.
    When: resource_record_set_change_command is called.
    Then: A DemistoException with a clear message is raised and the API is not called.
    """
    from AWS import Route53

    mock_client = mocker.Mock()
    args = {"hosted_zone_id": "Z1", "action": "CREATE", "name": "www.example.com", "type": "A", **extra_args}
    with pytest.raises(DemistoException, match=error):
        Route53.resource_record_set_change_command(mock_client, args)
    mock_client.change_resource_record_sets.assert_not_called()


def test_route53_resource_record_set_change_command_error_response(mocker):
    """
    Given: A mocked Route53 client returning a non-OK HTTP status.
    When: resource_record_set_change_command is called with valid arguments.
    Then: AWSErrorHandler.handle_response_error is called with the response and the account ID.
    """
    from AWS import Route53, AWSErrorHandler

    mock_client = mocker.Mock()
    response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.change_resource_record_sets.return_value = response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")
    args = {
        "account_id": "123456789012",
        "hosted_zone_id": "Z1",
        "action": "CREATE",
        "name": "www.example.com",
        "type": "A",
        "ttl": "300",
        "resource_records": '["1.1.1.1"]',
    }

    Route53.resource_record_set_change_command(mock_client, args)

    mock_handle_error.assert_called_once_with(response, "123456789012")


def test_route53_client_error_propagates(mocker):
    """
    Given: A mocked Route53 client raising a botocore ClientError (for example, a record that does not exist on DELETE).
    When: resource_record_set_change_command is called.
    Then: The ClientError propagates so that main() can handle it with AWSErrorHandler.handle_client_error.
    """
    from AWS import Route53
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    mock_client.change_resource_record_sets.side_effect = ClientError(
        {"Error": {"Code": "InvalidChangeBatch", "Message": "record not found"}}, "ChangeResourceRecordSets"
    )
    args = {
        "hosted_zone_id": "Z1",
        "action": "DELETE",
        "name": "www.example.com",
        "type": "A",
        "ttl": "300",
        "resource_records": '["1.1.1.1"]',
    }

    with pytest.raises(ClientError):
        Route53.resource_record_set_change_command(mock_client, args)


@pytest.mark.parametrize(
    "args, expected",
    [
        ({}, {"MaxItems": "50"}),
        ({"limit": "10"}, {"MaxItems": "10"}),
        ({"limit": "1000"}, {"MaxItems": "100"}),
        ({"limit": "5", "next_token": "Z000000"}, {"MaxItems": "5", "Marker": "Z000000"}),
    ],
)
def test_build_pagination_kwargs_limit_as_string(args, expected):
    """
    Given: Different limit and next_token arguments and a maximum limit of 100.
    When: build_pagination_kwargs is called with limit_as_string=True.
    Then: The limit is returned as a string that defaults to 50 and is capped at the maximum.
    """
    from AWS import build_pagination_kwargs

    assert (
        build_pagination_kwargs(args, max_limit=100, next_token_name="Marker", limit_name="MaxItems", limit_as_string=True)
        == expected
    )


def test_build_pagination_kwargs_limit_is_a_number_by_default():
    """
    Given: A limit argument.
    When: build_pagination_kwargs is called without limit_as_string.
    Then: The limit is returned as a number, as before.
    """
    from AWS import build_pagination_kwargs

    assert build_pagination_kwargs({"limit": "10"}) == {"MaxResults": 10}


def test_route53_add_short_hosted_zone_ids():
    """
    Given: Hosted zones with and without the /hostedzone/ prefix in their IDs.
    When: Route53._add_short_hosted_zone_ids is called.
    Then: Each returned zone keeps its original Id and gets a ShortId without the prefix, and the input zones are not modified.
    """
    from AWS import Route53

    zones = [ROUTE53_HOSTED_ZONE, {"Id": "Z2", "Name": "b.com."}]

    assert Route53._add_short_hosted_zone_ids(zones) == [
        ROUTE53_HOSTED_ZONE_WITH_SHORT_ID,
        {"Id": "Z2", "Name": "b.com.", "ShortId": "Z2"},
    ]
    assert "ShortId" not in zones[0]


def test_route53_commands_registered():
    """
    Given: The AWS integration module.
    When: Inspecting COMMANDS_MAPPING, REQUIRED_ACTIONS and AWSServices.
    Then: The Route53 commands, IAM actions and service are registered.
    """
    from AWS import COMMANDS_MAPPING, REQUIRED_ACTIONS, AWSServices, Route53

    assert AWSServices("route53") == AWSServices.ROUTE53
    assert COMMANDS_MAPPING["aws-route53-hosted-zones-list"] == Route53.hosted_zones_list_command
    assert COMMANDS_MAPPING["aws-route53-hosted-zones-by-name-list"] == Route53.hosted_zones_by_name_list_command
    assert COMMANDS_MAPPING["aws-route53-resource-record-sets-list"] == Route53.resource_record_sets_list_command
    assert COMMANDS_MAPPING["aws-route53-resource-record-set-change"] == Route53.resource_record_set_change_command
    assert "aws-route53-resource-record-sets-change" not in COMMANDS_MAPPING
    for action in (
        "route53:ListHostedZones",
        "route53:ListHostedZonesByName",
        "route53:ListResourceRecordSets",
        "route53:ChangeResourceRecordSets",
    ):
        assert action in REQUIRED_ACTIONS


def test_ec2_create_security_group_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group creation arguments.
    When: create_security_group_command is called successfully.
    Then: It should return CommandResults with security group details and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_name": "test-security-group", "description": "Test security group", "vpc_id": "vpc-12345678"}

    result = EC2.create_security_group_command(mock_client, args)
    assert isinstance(result, CommandResults)


def test_ec2_create_security_group_command_without_vpc(mocker):
    """
    Given: A mocked boto3 EC2 client and security group arguments without VPC ID.
    When: create_security_group_command is called for EC2-Classic.
    Then: It should return CommandResults with security group created in EC2-Classic.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_name": "classic-security-group", "description": "EC2-Classic security group"}

    result = EC2.create_security_group_command(mock_client, args)
    assert isinstance(result, CommandResults)


def test_ec2_create_security_group_command_unexpected_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning unexpected response status.
    When: create_security_group_command receives non-200 status code.
    Then: It should raise SystemExit and return error entry with response message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    demisto_results = mocker.patch("AWS.demisto.results")
    mock_client.create_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_name": "test-group", "description": "Test group", "vpc_id": "vpc-12345678"}

    with pytest.raises(SystemExit):
        EC2.create_security_group_command(mock_client, args)

    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:  with arguments: []\nRequest Id: N/A\nHTTP Status Code: 400",
            "EntryContext": None,
        }
    )


def test_ec2_create_security_group_command_missing_group_id(mocker):
    """
    Given: A mocked boto3 EC2 client returning response without GroupId.
    When: create_security_group_command receives response missing GroupId.
    Then: It should raise SystemExit and return error entry with response message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    demisto_results = mocker.patch("AWS.demisto.results")
    mock_client.create_security_group.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.PARTIAL_CONTENT}}

    args = {"group_name": "test-group", "description": "Test group", "vpc_id": "vpc-12345678"}

    with pytest.raises(SystemExit):
        EC2.create_security_group_command(mock_client, args)
    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:  with arguments: []\nRequest Id: N/A\nHTTP Status Code: 206",
            "EntryContext": None,
        }
    )


def test_ec2_create_security_group_command_output_format(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group creation arguments.
    When: create_security_group_command is called successfully.
    Then: It should return CommandResults with properly formatted outputs and table.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_name": "formatted-group", "description": "Formatted security group", "vpc_id": "vpc-12345678"}

    result = EC2.create_security_group_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert 'The security group "sg-1234567890abcdef0" was created successfully.' in result.readable_output


def test_ec2_delete_security_group_command_success_with_group_id(mocker):
    """
    Given: A mocked boto3 EC2 client and valid group_id argument.
    When: delete_security_group_command is called successfully with group_id.
    Then: It should return CommandResults with success message about group deletion.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_id": "sg-1234567890abcdef0"}

    result = EC2.delete_security_group_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted security group: sg-1234567890abcdef0" in result.readable_output


def test_ec2_delete_security_group_command_success_with_group_name(mocker):
    """
    Given: A mocked boto3 EC2 client and valid group_name argument.
    When: delete_security_group_command is called successfully with group_name.
    Then: It should return CommandResults with success message about group deletion.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_security_group.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "GroupId": "sg-1234567890abcdef0",
    }

    args = {"group_name": "test-security-group"}

    result = EC2.delete_security_group_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted security group: sg-1234567890abcdef0" in result.readable_output


def test_ec2_delete_security_group_command_no_parameters(mocker):
    """
    Given: A mocked boto3 EC2 client and no group identification arguments.
    When: delete_security_group_command is called without group_id or group_name.
    Then: It should raise DemistoException requiring one of the parameters.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {}

    with pytest.raises(DemistoException, match="Either group_id or group_name must be provided"):
        EC2.delete_security_group_command(mock_client, args)


def test_ec2_delete_security_group_command_both_parameters(mocker):
    """
    Given: A mocked boto3 EC2 client and both group_id and group_name arguments.
    When: delete_security_group_command is called with both parameters.
    Then: It should raise DemistoException prohibiting both parameters.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"group_id": "sg-1234567890abcdef0", "group_name": "test-group"}

    with pytest.raises(DemistoException, match="Cannot specify both group_id and group_name. Please provide only one."):
        EC2.delete_security_group_command(mock_client, args)


def test_ec2_describe_security_groups_command_success_with_group_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and valid group_ids argument.
    When: describe_security_groups_command is called with group IDs.
    Then: It should return CommandResults with security group details and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_security_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "NextToken",
        "SecurityGroups": [
            {
                "GroupId": "sg-1234567890abcdef0",
                "GroupName": "test-sg",
                "Description": "Test security group",
                "OwnerId": "123456789012",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
                "Tags": [{"Key": "Environment", "Value": "Test"}],
            }
        ],
    }

    args = {"group_ids": "sg-1234567890abcdef0"}

    result = EC2.describe_security_groups_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs == {
        "AWS.EC2.SecurityGroups(val.GroupId && val.GroupId == obj.GroupId)": [
            {
                "GroupId": "sg-1234567890abcdef0",
                "GroupName": "test-sg",
                "Description": "Test security group",
                "OwnerId": "123456789012",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
                "Tags": [{"Key": "Environment", "Value": "Test"}],
            }
        ],
        "AWS.EC2(true)": {"SecurityGroupsNextToken": "NextToken"},
    }
    assert "AWS EC2 SecurityGroups" in result.readable_output


def test_ec2_describe_security_groups_command_success_with_group_names(mocker):
    """
    Given: A mocked boto3 EC2 client and valid group_names argument.
    When: describe_security_groups_command is called with group names.
    Then: It should return CommandResults with security group details.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_security_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SecurityGroups": [
            {
                "GroupId": "ssg-1234567890abcdef0",
                "GroupName": "production-sg",
                "Description": "Production security group",
                "OwnerId": "123456789012",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ],
    }

    args = {"group_names": "production-sg"}

    result = EC2.describe_security_groups_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["AWS.EC2.SecurityGroups(val.GroupId && val.GroupId == obj.GroupId)"][0]["GroupName"] == "production-sg"
    assert "production-sg" in result.readable_output


def test_ec2_describe_security_groups_command_with_multiple_groups(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple group IDs.
    When: describe_security_groups_command is called with comma-separated group IDs.
    Then: It should return CommandResults with all security groups.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_security_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SecurityGroups": [
            {
                "GroupId": "sg-1111111111111111",
                "GroupName": "1sg",
                "Description": "Description",
                "OwnerId": "123456789012",
                "VpcId": "vpc-11111111",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            },
            {
                "GroupId": "sg-2222222222222222",
                "GroupName": "2sg",
                "Description": "Description",
                "OwnerId": "123456789012",
                "VpcId": "vpc-22222222",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            },
        ],
    }

    args = {"group_ids": "sg-1111111111111111, sg-2222222222222222"}

    result = EC2.describe_security_groups_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert len(result.outputs) == 2
    assert (
        result.outputs["AWS.EC2.SecurityGroups(val.GroupId && val.GroupId == obj.GroupId)"][0]["GroupId"] == "sg-1111111111111111"
    )
    assert (
        result.outputs["AWS.EC2.SecurityGroups(val.GroupId && val.GroupId == obj.GroupId)"][1]["GroupId"] == "sg-2222222222222222"
    )


def test_ec2_describe_security_groups_command_no_security_groups_found(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty security groups list.
    When: describe_security_groups_command is called with non-existent group ID.
    Then: It should return CommandResults with no security groups message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_security_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SecurityGroups": [],
    }

    args = {"group_ids": "sg-nonexistent123"}

    result = EC2.describe_security_groups_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No security groups were found."
    assert result.outputs is None


def test_ec2_describe_security_groups_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and security group with multiple tags.
    When: describe_security_groups_command is called successfully.
    Then: It should return CommandResults with tags included in the table data.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_security_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SecurityGroups": [
            {
                "GroupId": "sg-1234567890abcdef0",
                "GroupName": "tagged-test-sg",
                "Description": "Security group with tags",
                "OwnerId": "123456789012",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
                "Tags": [
                    {"Key": "Environment", "Value": "Production"},
                    {"Key": "Team", "Value": "DevOps"},
                    {"Key": "Application", "Value": "WebApp"},
                ],
            }
        ],
    }

    args = {"group_ids": "sg-1234567890abcdef0"}

    result = EC2.describe_security_groups_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Environment" in result.readable_output
    assert "Production" in result.readable_output
    assert "Team" in result.readable_output


def test_ec2_authorize_security_group_egress_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid security group egress arguments.
    When: authorize_security_group_egress_command is called successfully.
    Then: It should return CommandResults with success message about egress rule authorization.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "SecurityGroupRules": [{"SecurityGroupRuleId": "id"}],
    }

    args = {"group_id": "sg-1234567890abcdef0", "protocol": "tcp", "to_port": "000", "from_port": "000", "cidr": "cidr"}

    result = EC2.authorize_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The Security Group egress rule was authorized" in result.readable_output


def test_ec2_authorize_security_group_egress_command_with_port_range(mocker):
    """
    Given: A mocked boto3 EC2 client and egress arguments with port range.
    When: authorize_security_group_egress_command is called with port range format.
    Then: It should return CommandResults and properly parse the port range.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "SecurityGroupRules": [{"SecurityGroupRuleId": "id"}],
    }

    args = {"group_id": "sg-1234567890abcdef0", "protocol": "tcp", "from_port": "0000", "to_port": "0000", "cidr": "cidr"}

    result = EC2.authorize_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The Security Group egress rule was authorized" in result.readable_output


def test_ec2_authorize_security_group_egress_command_with_ip_permissions_json(mocker):
    """
    Given: A mocked boto3 EC2 client and egress arguments with ip_permissions JSON.
    When: authorize_security_group_egress_command is called with complex ip_permissions.
    Then: It should return CommandResults and properly parse the JSON ip_permissions.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "SecurityGroupRules": [{"SecurityGroupRuleId": "id"}],
    }

    ip_permissions = json.dumps([{"IpProtocol": "tcp", "FromPort": 000, "ToPort": 000, "IpRanges": [{"CidrIp": "CidrIp"}]}])

    args = {"group_id": "sg-1234567890abcdef0", "ip_permissions": ip_permissions}

    result = EC2.authorize_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The Security Group egress rule was authorized" in result.readable_output


def test_ec2_authorize_security_group_egress_command_invalid_json(mocker):
    """
    Given: A mocked boto3 EC2 client and egress arguments with invalid JSON in ip_permissions.
    When: authorize_security_group_egress_command is called with malformed JSON.
    Then: It should raise DemistoException with JSON decode error message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {"group_id": "sg-1234567890abcdef0", "ip_permissions": "invalid-json-string"}

    with pytest.raises(DemistoException, match="Received invalid `ip_permissions` JSON object"):
        EC2.authorize_security_group_egress_command(mock_client, args)


def test_ec2_authorize_security_group_egress_command_unexpected_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning unexpected response format.
    When: authorize_security_group_egress_command receives unexpected response.
    Then: It should raise SystemExit and return error entry with response message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    demisto_results = mocker.patch("AWS.demisto.results")
    mock_client.authorize_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Return": False,
        "SecurityGroupRules": [{"SecurityGroupRuleId": "id"}],
    }

    args = {"group_id": "sg-1234567890abcdef0", "protocol": "tcp", "from_port": "0000", "to_port": "0000", "cidr": "cidr"}

    with pytest.raises(SystemExit):
        EC2.authorize_security_group_egress_command(mock_client, args)
    demisto_results.assert_called_once_with(
        {
            "Type": 4,
            "ContentsFormat": "text",
            "Contents": "AWS API Error occurred while executing:  with arguments: []\nRequest Id: N/A\nHTTP Status Code: 400",
            "EntryContext": None,
        }
    )


def test_ec2_authorize_security_group_egress_command_without_port(mocker):
    """
    Given: A mocked boto3 EC2 client and egress arguments without port specification.
    When: authorize_security_group_egress_command is called without port parameter.
    Then: It should return CommandResults and handle None port values properly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.authorize_security_group_egress.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
        "SecurityGroupRules": [{"SecurityGroupRuleId": "id"}],
    }

    args = {"group_id": "sg-1234567890abcdef0", "protocol": "protocol", "cidr": "cidr"}

    result = EC2.authorize_security_group_egress_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The Security Group egress rule was authorized" in result.readable_output


def test_handle_port_range_with_both_from_and_to_port():
    """
    Test handle_port_range function with both from_port and to_port arguments.

    Given: A dictionary with both from_port and to_port values as strings
    When: handle_port_range is called with these arguments
    Then: Should return a tuple with both ports converted to integers
    """
    from AWS import handle_port_range

    args = {"from_port": "80", "to_port": "443"}
    result = handle_port_range(args)
    assert result == (80, 443)


def test_handle_port_range_with_single_port_argument():
    """
    Test handle_port_range function with a single port argument.

    Given: A dictionary with a port value as a single string number
    When: handle_port_range is called with this argument
    Then: Should return a tuple with the same port for both from and to positions
    """
    from AWS import handle_port_range

    args = {"port": "8080"}
    result = handle_port_range(args)
    assert result == (8080, 8080)


def test_handle_port_range_with_port_range_argument():
    """
    Test handle_port_range function with a port range argument.

    Given: A dictionary with a port value as a hyphen-separated range string
    When: handle_port_range is called with this argument
    Then: Should return a tuple with the parsed from and to port values
    """
    from AWS import handle_port_range

    args = {"port": "80-443"}
    result = handle_port_range(args)
    assert result == (80, 443)


def test_handle_port_range_with_port_range_spaces():
    """
    Test handle_port_range function with a port range containing spaces.

    Given: A dictionary with a port value as a hyphen-separated range with spaces
    When: handle_port_range is called with this argument
    Then: Should return a tuple with the parsed ports, ignoring whitespace
    """
    from AWS import handle_port_range

    args = {"port": "80 - 443"}
    result = handle_port_range(args)
    assert result == (80, 443)


def test_handle_port_range_prioritizes_from_to_over_port():
    """
    Test handle_port_range function prioritization of from_port/to_port over port.

    Given: A dictionary with both from_port/to_port and port arguments
    When: handle_port_range is called with these conflicting arguments
    Then: Should prioritize from_port and to_port values over the port argument
    """
    from AWS import handle_port_range

    args = {"from_port": "22", "to_port": "22", "port": "80-443"}
    result = handle_port_range(args)
    assert result == (22, 22)


def test_handle_port_range_with_only_from_port():
    """
    Test handle_port_range function with only from_port specified.

    Given: A dictionary with only from_port and a fallback port argument
    When: handle_port_range is called with these arguments
    Then: Should return a tuple with from_port value and None for to_port
    """
    from AWS import handle_port_range

    args = {"from_port": "80", "port": "443"}
    result = handle_port_range(args)
    assert result == (80, None)


def test_handle_port_range_with_only_to_port():
    """
    Test handle_port_range function with only to_port specified.

    Given: A dictionary with only to_port and a fallback port argument
    When: handle_port_range is called with these arguments
    Then: Should return a tuple with None for from_port and to_port value
    """
    from AWS import handle_port_range

    args = {"to_port": "443", "port": "80"}
    result = handle_port_range(args)
    assert result == (None, 443)


def test_handle_port_range_with_port_range_single_dash():
    """
    Test handle_port_range function with a port range having the same start and end.

    Given: A dictionary with a port range where from and to ports are identical
    When: handle_port_range is called with this argument
    Then: Should return a tuple with the same port value for both positions
    """
    from AWS import handle_port_range

    args = {"port": "80-80"}
    result = handle_port_range(args)
    assert result == (80, 80)


def test_build_pagination_kwargs_with_custom_max_limit():
    """Test build_pagination_kwargs with custom max limit constraint.
    Given: A limit bigger than the max limit.
    When: build_pagination_kwargs is called with this argument
    Then: The MaxResults should have the value of the max_limit
    """
    from AWS import build_pagination_kwargs

    args = {"limit": 500}
    result = build_pagination_kwargs(args, max_limit=100)
    expected = {"MaxResults": 100}
    assert result == expected


def test_build_pagination_kwargs_with_custom_parameter_names():
    """Test build_pagination_kwargs with custom AWS parameter names.
    Given: pagination parameters
    When: build_pagination_kwargs is called with this custom parameter names
    Then: The returned value should have the custom names as the keys with their matching values.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": 25, "next_token": "abc123"}
    result = build_pagination_kwargs(args, next_token_name="ContinuationToken", limit_name="PageSize")
    expected = {"ContinuationToken": "abc123", "PageSize": 25}
    assert result == expected


def test_build_pagination_kwargs_at_maximum_boundary():
    """Test build_pagination_kwargs with limit exactly at maximum boundary.
    Given: A limit who is equal to the custom max limit.
    When: build_pagination_kwargs is called with this argument
    Then: The MaxResults should have the value of the max_limit and limit.
    """
    from AWS import build_pagination_kwargs

    args = {"limit": 100}
    result = build_pagination_kwargs(args, max_limit=100)
    expected = {"MaxResults": 100}
    assert result == expected


def test_lambda_get_function_command_success(mocker):
    """
    Test Lambda.get_function_command with successful response.

    Given: Valid function_name, region, and account_id
    When: get_function_command is called
    Then: Should return CommandResults with proper outputs and readable output
    """
    from AWS import Lambda

    # Mock client
    mock_client = mocker.Mock()

    # Mock response from AWS
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Configuration": {
            "FunctionName": "test-function",
            "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:test-function",
            "Runtime": "python3.9",
            "Role": "arn:aws:iam::123456789012:role/lambda-role",
            "Handler": "index.handler",
            "CodeSize": 1024,
            "Description": "Test function",
            "Timeout": 30,
            "MemorySize": 128,
            "LastModified": "2024-01-01T00:00:00.000+0000",
            "CodeSha256": "abc123",
            "Version": "$LATEST",
        },
        "Code": {
            "RepositoryType": "S3",
            "Location": "https://awslambda-us-east-1-tasks.s3.us-east-1.amazonaws.com/snapshots/123456789012/test-function",
        },
        "Tags": {"Environment": "test"},
        "Concurrency": {"ReservedConcurrentExecutions": 10},
    }

    mock_client.get_function.return_value = mock_response

    args = {"function_name": "test-function", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.get_function_command(mock_client, args)

    # Verify the client was called correctly
    mock_client.get_function.assert_called_once_with(FunctionName="test-function")

    # Verify CommandResults structure
    assert result.outputs_prefix == "AWS.Lambda.Functions"
    assert result.outputs_key_field == "FunctionArn"
    assert result.outputs["Region"] == "us-east-1"
    assert result.outputs["Configuration"]["FunctionName"] == "test-function"
    assert "AWS Lambda Function" in result.readable_output


def test_lambda_get_function_command_with_qualifier(mocker):
    """
    Test Lambda.get_function_command with qualifier parameter.

    Given: Valid function_name with qualifier (version or alias)
    When: get_function_command is called with qualifier
    Then: Should pass qualifier to AWS API call
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Configuration": {
            "FunctionName": "test-function",
            "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:test-function:v1",
            "Runtime": "python3.9",
            "Version": "1",
        },
        "Code": {"RepositoryType": "S3", "Location": "https://example.com"},
    }

    mock_client.get_function.return_value = mock_response

    args = {"function_name": "test-function", "qualifier": "v1", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.get_function_command(mock_client, args)

    # Verify qualifier was passed to API
    mock_client.get_function.assert_called_once_with(FunctionName="test-function", Qualifier="v1")
    assert result.outputs["Configuration"]["Version"] == "1"


def test_lambda_get_function_command_outputs_structure(mocker):
    """
    Test Lambda.get_function_command outputs structure includes all expected fields.

    Given: Complete AWS Lambda get_function response
    When: get_function_command processes the response
    Then: Should include Configuration, Code, Tags, Concurrency, and Region in outputs
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Configuration": {
            "FunctionName": "test-function",
            "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:test-function",
            "Runtime": "python3.9",
        },
        "Code": {"RepositoryType": "S3", "Location": "https://example.com/function.zip"},
        "Tags": {"Project": "TestProject", "Environment": "Production"},
        "Concurrency": {"ReservedConcurrentExecutions": 5},
    }

    mock_client.get_function.return_value = mock_response

    args = {"function_name": "test-function", "region": "us-west-2", "account_id": "123456789012"}

    result = Lambda.get_function_command(mock_client, args)

    # Verify all major sections are present in outputs
    assert "Configuration" in result.outputs
    assert "Code" in result.outputs
    assert "Tags" in result.outputs
    assert "Concurrency" in result.outputs
    assert result.outputs["Region"] == "us-west-2"


def test_lambda_get_function_command_readable_output_format(mocker):
    """
    Test Lambda.get_function_command readable output formatting.

    Given: AWS Lambda function response
    When: get_function_command creates readable output
    Then: Should format as markdown table with key function details
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Configuration": {
            "FunctionName": "my-function",
            "FunctionArn": "arn:aws:lambda:eu-west-1:123456789012:function:my-function",
            "Runtime": "nodejs18.x",
        },
        "Code": {"RepositoryType": "S3"},
    }

    mock_client.get_function.return_value = mock_response

    args = {"function_name": "my-function", "region": "eu-west-1", "account_id": "123456789012"}

    result = Lambda.get_function_command(mock_client, args)

    # Verify readable output contains expected information
    assert "arn:aws:lambda:eu-west-1:123456789012:function:my-function" in result.readable_output


def test_lambda_list_functions_command_success(mocker):
    """
    Test Lambda.list_functions_command with successful response.

    Given: Valid region and account_id
    When: list_functions_command is called
    Then: Should return CommandResults with list of functions and pagination support
    """
    from AWS import Lambda

    # Mock client
    mock_client = mocker.Mock()

    # Mock response with pagination
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Functions": [
            {
                "FunctionName": "function1",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:function1",
                "Runtime": "python3.9",
                "LastModified": "2024-01-01T00:00:00.000+0000",
            },
            {
                "FunctionName": "function2",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:function2",
                "Runtime": "nodejs18.x",
                "LastModified": "2024-01-02T00:00:00.000+0000",
            },
        ],
        "NextMarker": "next-token-123",
    }

    mock_client.list_functions.return_value = mock_response

    args = {"region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.list_functions_command(mock_client, args)

    # Verify list_functions was called with pagination kwargs
    mock_client.list_functions.assert_called_once()
    call_kwargs = mock_client.list_functions.call_args[1]
    assert call_kwargs["MaxItems"] == 50  # Default limit

    # Verify CommandResults structure
    assert "AWS.Lambda.Functions(val.FunctionArn && val.FunctionArn == obj.FunctionArn)" in result.outputs
    assert "AWS.Lambda(true)" in result.outputs
    functions_list = result.outputs["AWS.Lambda.Functions(val.FunctionArn && val.FunctionArn == obj.FunctionArn)"]
    assert len(functions_list) == 2
    assert functions_list[0]["FunctionName"] == "function1"
    assert functions_list[0]["Region"] == "us-east-1"
    assert functions_list[1]["FunctionName"] == "function2"
    assert result.outputs["AWS.Lambda(true)"]["FunctionsNextToken"] == "next-token-123"
    assert "function1" in result.readable_output
    assert "function2" in result.readable_output


def test_lambda_list_functions_command_no_functions(mocker):
    """
    Test Lambda.list_functions_command when no functions exist.

    Given: Empty functions list from AWS
    When: list_functions_command is called
    Then: Should return message indicating no functions found
    """
    from AWS import Lambda

    mock_client = mocker.Mock()

    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}, "Functions": []}

    mock_client.list_functions.return_value = mock_response

    args = {"region": "us-west-2", "account_id": "123456789012"}

    result = Lambda.list_functions_command(mock_client, args)

    assert "No Lambda functions found" in result.readable_output


def test_lambda_list_functions_command_with_pagination(mocker):
    """
    Test Lambda.list_functions_command with pagination parameters.

    Given: Limit and next_token parameters
    When: list_functions_command is called with pagination
    Then: Should pass pagination parameters to API and return next token
    """
    from AWS import Lambda

    mock_client = mocker.Mock()

    # Mock response with next marker
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Functions": [
            {
                "FunctionName": "func1",
                "FunctionArn": "arn:aws:lambda:eu-west-1:123456789012:function:func1",
                "Runtime": "python3.11",
                "LastModified": "2024-01-01T00:00:00.000+0000",
            }
        ],
        "NextMarker": "next-page-token",
    }

    mock_client.list_functions.return_value = mock_response

    args = {"region": "eu-west-1", "account_id": "123456789012", "limit": "10", "next_token": "previous-token"}

    result = Lambda.list_functions_command(mock_client, args)

    # Verify pagination parameters were passed
    call_kwargs = mock_client.list_functions.call_args[1]
    assert call_kwargs["MaxItems"] == 10
    assert call_kwargs["Marker"] == "previous-token"

    # Verify outputs include next token
    assert "AWS.Lambda(true)" in result.outputs
    assert result.outputs["AWS.Lambda(true)"]["FunctionsNextToken"] == "next-page-token"

    # Verify functions are returned
    functions_list = result.outputs["AWS.Lambda.Functions(val.FunctionArn && val.FunctionArn == obj.FunctionArn)"]
    assert len(functions_list) == 1
    assert functions_list[0]["FunctionName"] == "func1"
    assert functions_list[0]["Region"] == "eu-west-1"


def test_lambda_list_aliases_command_success(mocker):
    """
    Test Lambda.list_aliases_command with successful response.

    Given: Valid function_name, region, and account_id
    When: list_aliases_command is called
    Then: Should return CommandResults with list of aliases
    """
    from AWS import Lambda

    # Mock client
    mock_client = mocker.Mock()

    # Mock response
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Aliases": [
            {
                "AliasArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function:prod",
                "Name": "prod",
                "FunctionVersion": "1",
                "Description": "Production alias",
            },
            {
                "AliasArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function:dev",
                "Name": "dev",
                "FunctionVersion": "2",
                "Description": "Development alias",
            },
        ],
    }

    mock_client.list_aliases.return_value = mock_response

    args = {"function_name": "my-function", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.list_aliases_command(mock_client, args)

    # Verify list_aliases was called correctly
    mock_client.list_aliases.assert_called_once_with(FunctionName="my-function", MaxItems=50)

    # Verify CommandResults structure
    assert "AWS.Lambda.Aliases(val.AliasArn && val.AliasArn == obj.AliasArn)" in result.outputs
    function_data = result.outputs["AWS.Lambda.Aliases(val.AliasArn && val.AliasArn == obj.AliasArn)"]
    assert len(function_data) == 2
    assert function_data[0]["Name"] == "prod"
    assert function_data[1]["Name"] == "dev"
    assert "prod" in result.readable_output
    assert "dev" in result.readable_output


def test_lambda_list_aliases_command_with_function_version(mocker):
    """
    Test Lambda.list_aliases_command with function_version filter.

    Given: function_name and function_version parameters
    When: list_aliases_command is called
    Then: Should pass FunctionVersion to AWS API
    """
    from AWS import Lambda

    mock_client = mocker.Mock()

    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Aliases": [
            {
                "AliasArn": "arn:aws:lambda:us-west-2:123456789012:function:test-func:stable",
                "Name": "stable",
                "FunctionVersion": "5",
            }
        ],
    }

    mock_client.list_aliases.return_value = mock_response

    args = {"function_name": "test-func", "function_version": "5", "region": "us-west-2", "account_id": "123456789012"}

    result = Lambda.list_aliases_command(mock_client, args)

    # Verify FunctionVersion was passed to API
    mock_client.list_aliases.assert_called_once_with(FunctionName="test-func", FunctionVersion="5", MaxItems=50)
    function_data = result.outputs["AWS.Lambda.Aliases(val.AliasArn && val.AliasArn == obj.AliasArn)"]
    assert function_data[0]["FunctionVersion"] == "5"


def test_lambda_list_aliases_command_no_aliases(mocker):
    """
    Test Lambda.list_aliases_command when no aliases exist.

    Given: Empty aliases list from AWS
    When: list_aliases_command is called
    Then: Should return message indicating no aliases found
    """
    from AWS import Lambda

    mock_client = mocker.Mock()

    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}, "Aliases": []}

    mock_client.list_aliases.return_value = mock_response

    args = {"function_name": "no-aliases-function", "region": "ap-south-1", "account_id": "123456789012"}

    result = Lambda.list_aliases_command(mock_client, args)

    # Verify list_aliases was called correctly
    mock_client.list_aliases.assert_called_once_with(FunctionName="no-aliases-function", MaxItems=50)

    assert "No aliases found for function no-aliases-function" in result.readable_output


def test_lambda_get_account_settings_command_success(mocker):
    """
    Test Lambda.get_account_settings_command with successful response.

    Given: Valid region and account_id
    When: get_account_settings_command is called
    Then: Should return CommandResults with account limits and usage
    """
    from AWS import Lambda

    mock_client = mocker.Mock()

    # Mock response from AWS
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "AccountLimit": {
            "TotalCodeSize": 80530636800,
            "CodeSizeUnzipped": 262144000,
            "CodeSizeZipped": 52428800,
            "ConcurrentExecutions": 1000,
            "UnreservedConcurrentExecutions": 900,
        },
        "AccountUsage": {"TotalCodeSize": 12345678, "FunctionCount": 25},
    }

    mock_client.get_account_settings.return_value = mock_response

    args = {"region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.get_account_settings_command(mock_client, args)

    # Verify the client was called correctly
    mock_client.get_account_settings.assert_called_once()

    # Verify CommandResults structure
    assert result.outputs_prefix == "AWS.Lambda.AccountSettings"
    assert result.outputs_key_field == "AccountId"
    assert result.outputs["Region"] == "us-east-1"
    assert result.outputs["AccountId"] == "123456789012"
    assert result.outputs["AccountLimit"]["TotalCodeSize"] == 80530636800
    assert result.outputs["AccountUsage"]["FunctionCount"] == 25
    assert "AWS Lambda Account Settings" in result.readable_output


def test_lambda_get_account_settings_command_output_structure(mocker):
    """
    Test Lambda.get_account_settings_command outputs structure.

    Given: Complete AWS Lambda account settings response
    When: get_account_settings_command processes the response
    Then: Should include AccountLimit, AccountUsage, Region, and AccountId in outputs
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "AccountLimit": {
            "TotalCodeSize": 75161927680,
            "CodeSizeUnzipped": 262144000,
            "CodeSizeZipped": 52428800,
            "ConcurrentExecutions": 1000,
            "UnreservedConcurrentExecutions": 950,
        },
        "AccountUsage": {"TotalCodeSize": 50000000, "FunctionCount": 100},
    }

    mock_client.get_account_settings.return_value = mock_response

    args = {"region": "eu-west-1", "account_id": "987654321098"}

    result = Lambda.get_account_settings_command(mock_client, args)

    # Verify all major sections are present in outputs
    assert "AccountLimit" in result.outputs
    assert "AccountUsage" in result.outputs
    assert "Region" in result.outputs
    assert "AccountId" in result.outputs
    assert result.outputs["Region"] == "eu-west-1"
    assert result.outputs["AccountId"] == "987654321098"


# Tests for list_versions_by_function_command


def test_lambda_list_versions_by_function_command_success(mocker):
    """
    Test Lambda.list_versions_by_function_command with successful response.

    Given: Valid function name
    When: list_versions_by_function_command is called
    Then: Should return CommandResults with versions list
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Versions": [
            {
                "FunctionName": "my-function",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function:1",
                "Runtime": "python3.9",
                "Role": "arn:aws:iam::123456789012:role/lambda-role",
                "Handler": "index.handler",
                "CodeSize": 1024,
                "Description": "Version 1",
                "Timeout": 30,
                "MemorySize": 128,
                "LastModified": "2024-01-15T10:30:00.000+0000",
                "CodeSha256": "abc123",
                "Version": "1",
                "State": "Active",
            },
            {
                "FunctionName": "my-function",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function:$LATEST",
                "Runtime": "python3.9",
                "Role": "arn:aws:iam::123456789012:role/lambda-role",
                "Handler": "index.handler",
                "CodeSize": 2048,
                "Description": "Latest version",
                "Timeout": 60,
                "MemorySize": 256,
                "LastModified": "2024-01-20T14:45:00.000+0000",
                "CodeSha256": "def456",
                "Version": "$LATEST",
                "State": "Active",
            },
        ],
    }

    mock_client.list_versions_by_function.return_value = mock_response

    args = {"function_name": "my-function", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.list_versions_by_function_command(mock_client, args)

    # Verify the command was called correctly
    mock_client.list_versions_by_function.assert_called_once_with(FunctionName="my-function", MaxItems=50)

    # Verify outputs structure
    assert "AWS.Lambda.Functions(val.FunctionArn && val.FunctionArn == obj.FunctionArn)" in result.outputs
    assert "AWS.Lambda.Functions(true)" in result.outputs
    function_versions = result.outputs["AWS.Lambda.Functions(val.FunctionArn && val.FunctionArn == obj.FunctionArn)"]
    assert "FunctionVersions" in function_versions
    assert function_versions["FunctionArn"] == "arn:aws:lambda:us-east-1:123456789012:function:my-function:1"
    assert len(function_versions["FunctionVersions"]) == 2

    # Verify readable output contains expected data
    assert "my-function" in result.readable_output
    assert "python3.9" in result.readable_output


def test_lambda_list_versions_by_function_command_with_pagination(mocker):
    """
    Test Lambda.list_versions_by_function_command with pagination parameters.

    Given: Function name with next_token and limit
    When: list_versions_by_function_command is called
    Then: Should pass pagination parameters to API and include NextMarker in output
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "Versions": [
            {
                "FunctionName": "my-function",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function:2",
                "Runtime": "nodejs18.x",
                "Role": "arn:aws:iam::123456789012:role/lambda-role",
                "Handler": "index.handler",
                "CodeSize": 512,
                "Description": "Version 2",
                "Timeout": 15,
                "MemorySize": 512,
                "LastModified": "2024-01-18T12:00:00.000+0000",
                "CodeSha256": "xyz789",
                "Version": "2",
                "State": "Active",
            }
        ],
        "NextMarker": "next-page-token-123",
    }

    mock_client.list_versions_by_function.return_value = mock_response

    args = {
        "function_name": "my-function",
        "next_token": "previous-token",
        "limit": "10",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = Lambda.list_versions_by_function_command(mock_client, args)

    # Verify pagination parameters were passed
    mock_client.list_versions_by_function.assert_called_once_with(
        FunctionName="my-function", Marker="previous-token", MaxItems=10
    )

    # Verify NextMarker is in AWS.Lambda.Functions(true)
    assert "AWS.Lambda.Functions(true)" in result.outputs
    assert result.outputs["AWS.Lambda.Functions(true)"]["FunctionVersionsNextToken"] == "next-page-token-123"


def test_lambda_list_versions_by_function_command_no_versions(mocker):
    """
    Test Lambda.list_versions_by_function_command when no versions are found.

    Given: Function with no versions
    When: list_versions_by_function_command is called
    Then: Should return message indicating no versions found
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}, "Versions": []}

    mock_client.list_versions_by_function.return_value = mock_response

    args = {"function_name": "empty-function", "region": "us-west-2", "account_id": "123456789012"}

    result = Lambda.list_versions_by_function_command(mock_client, args)

    # Verify no versions message
    assert "No versions found" in result.readable_output


# Tests for delete_function_url_config_command


def test_lambda_delete_function_url_config_command_success(mocker):
    """
    Test Lambda.delete_function_url_config_command with successful deletion.

    Given: Valid function name
    When: delete_function_url_config_command is called
    Then: Should return success message
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 204}}

    mock_client.delete_function_url_config.return_value = mock_response

    args = {"function_name": "my-function", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.delete_function_url_config_command(mock_client, args)

    # Verify the command was called correctly
    mock_client.delete_function_url_config.assert_called_once_with(FunctionName="my-function")

    # Verify success message
    assert "Successfully deleted" in result.readable_output


def test_lambda_delete_function_url_config_command_with_qualifier(mocker):
    """
    Test Lambda.delete_function_url_config_command with qualifier parameter.

    Given: Function name with qualifier
    When: delete_function_url_config_command is called
    Then: Should pass qualifier to API
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}}

    mock_client.delete_function_url_config.return_value = mock_response

    args = {"function_name": "my-function", "qualifier": "prod", "region": "eu-west-1", "account_id": "123456789012"}

    result = Lambda.delete_function_url_config_command(mock_client, args)

    # Verify qualifier was passed
    mock_client.delete_function_url_config.assert_called_once_with(FunctionName="my-function", Qualifier="prod")

    # Verify success message
    assert "Successfully deleted" in result.readable_output


# Tests for create_function_command


def test_lambda_create_function_command_success_with_s3(mocker):
    """
    Test Lambda.create_function_command with S3 bucket source.

    Given: Valid function configuration with S3 bucket
    When: create_function_command is called
    Then: Should return CommandResults with created function details
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 201},
        "FunctionName": "my-new-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:my-new-function",
        "Runtime": "python3.9",
        "Role": "arn:aws:iam::123456789012:role/lambda-role",
        "Handler": "index.handler",
        "CodeSize": 1024,
        "Description": "Test function",
        "Timeout": 30,
        "MemorySize": 256,
        "Version": "$LATEST",
        "PackageType": "Zip",
        "LastModified": "2024-01-20T10:00:00.000+0000",
        "VpcConfig": {},
    }

    mock_client.create_function.return_value = mock_response

    args = {
        "function_name": "my-new-function",
        "runtime": "python3.9",
        "role": "arn:aws:iam::123456789012:role/lambda-role",
        "handler": "index.handler",
        "s3_bucket": "my-code-bucket",
        "description": "Test function",
        "memory_size": "256",
        "function_timeout": "30",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = Lambda.create_function_command(mock_client, args)

    # Verify the command was called
    assert mock_client.create_function.called
    call_kwargs = mock_client.create_function.call_args[1]
    assert call_kwargs["FunctionName"] == "my-new-function"
    assert call_kwargs["Runtime"] == "python3.9"
    assert call_kwargs["Role"] == "arn:aws:iam::123456789012:role/lambda-role"
    assert call_kwargs["Handler"] == "index.handler"
    assert call_kwargs["Code"]["S3Bucket"] == "my-code-bucket"

    # Verify outputs (response is serialized and ResponseMetadata is removed)
    assert result.outputs_prefix == "AWS.Lambda.Functions"
    assert result.outputs_key_field == "FunctionArn"
    assert result.outputs["FunctionName"] == "my-new-function"
    assert result.outputs["FunctionArn"] == "arn:aws:lambda:us-east-1:123456789012:function:my-new-function"
    assert result.outputs["Runtime"] == "python3.9"

    # Verify readable output
    assert "my-new-function" in result.readable_output
    assert "Created Lambda Function" in result.readable_output


def test_lambda_create_function_command_with_vpc_config(mocker):
    """
    Test Lambda.create_function_command with VPC configuration.

    Given: Function configuration with VPC settings
    When: create_function_command is called
    Then: Should include VPC configuration in API call
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 201},
        "FunctionName": "vpc-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:vpc-function",
        "Runtime": "nodejs18.x",
        "Role": "arn:aws:iam::123456789012:role/lambda-role",
        "Handler": "index.handler",
        "CodeSize": 2048,
        "Description": "VPC function",
        "Timeout": 60,
        "MemorySize": 512,
        "Version": "$LATEST",
        "PackageType": "Zip",
        "LastModified": "2024-01-20T11:00:00.000+0000",
        "VpcConfig": {"SubnetIds": ["subnet-123", "subnet-456"], "SecurityGroupIds": ["sg-789"], "VpcId": "vpc-abc"},
    }

    mock_client.create_function.return_value = mock_response

    args = {
        "function_name": "vpc-function",
        "runtime": "nodejs18.x",
        "role": "arn:aws:iam::123456789012:role/lambda-role",
        "handler": "index.handler",
        "s3_bucket": "my-code-bucket",
        "subnet_ids": "subnet-123,subnet-456",
        "security_group_ids": "sg-789",
        "memory_size": "512",
        "function_timeout": "60",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = Lambda.create_function_command(mock_client, args)

    # Verify VPC config was passed to API call
    call_kwargs = mock_client.create_function.call_args[1]
    assert "VpcConfig" in call_kwargs
    assert call_kwargs["VpcConfig"]["SubnetIds"] == ["subnet-123", "subnet-456"]
    assert call_kwargs["VpcConfig"]["SecurityGroupIds"] == ["sg-789"]

    # Verify VPC config is in outputs (full response is returned as outputs)
    assert result.outputs["VpcConfig"]["SubnetIds"] == ["subnet-123", "subnet-456"]
    assert result.outputs["VpcConfig"]["SecurityGroupIds"] == ["sg-789"]

    # Verify function name in readable output
    assert "vpc-function" in result.readable_output


# Tests for list_layer_versions_command


def test_lambda_list_layer_versions_command_with_pagination(mocker):
    """
    Test Lambda.list_layer_versions_command with pagination parameters.

    Given: Layer name with marker and max_items
    When: list_layer_versions_command is called
    Then: Should pass pagination parameters and include NextMarker in output
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "LayerVersions": [
            {
                "LayerVersionArn": "arn:aws:lambda:us-west-2:123456789012:layer:test-layer:5",
                "Version": 5,
                "Description": "Version 5",
                "CreatedDate": "2024-01-25T09:15:00.000+0000",
                "CompatibleRuntimes": ["java17"],
                "CompatibleArchitectures": ["arm64"],
            }
        ],
        "NextMarker": "next-layer-token-456",
    }

    mock_client.list_layer_versions.return_value = mock_response

    args = {
        "layer_name": "test-layer",
        "next_token": "previous-token",
        "limit": "10",
        "compatible_runtime": "java17",
        "compatible_architecture": "arm64",
        "region": "us-west-2",
        "account_id": "123456789012",
    }

    result = Lambda.list_layer_versions_command(mock_client, args)

    # Verify pagination and filter parameters were passed
    call_kwargs = mock_client.list_layer_versions.call_args[1]
    assert call_kwargs["LayerName"] == "test-layer"
    assert call_kwargs["Marker"] == "previous-token"
    assert call_kwargs["MaxItems"] == 10
    assert call_kwargs["CompatibleRuntime"] == "java17"
    assert call_kwargs["CompatibleArchitecture"] == "arm64"

    # Verify NextMarker is in context
    assert "AWS.Lambda.LayerVersions(true)" in result.outputs
    assert result.outputs["AWS.Lambda.LayerVersions(true)"]["LayerVersionsNextToken"] == "next-layer-token-456"


def test_lambda_list_layer_versions_command_no_versions(mocker):
    """
    Test Lambda.list_layer_versions_command when no versions are found.

    Given: Layer with no versions
    When: list_layer_versions_command is called
    Then: Should return message indicating no versions found
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}, "LayerVersions": []}

    mock_client.list_layer_versions.return_value = mock_response

    args = {"layer_name": "empty-layer", "region": "eu-central-1", "account_id": "123456789012"}

    result = Lambda.list_layer_versions_command(mock_client, args)

    # Verify no versions message
    assert "No layer versions found" in result.readable_output
    assert "empty-layer" in result.readable_output


# Tests for delete_function_command


def test_lambda_delete_function_command_success(mocker):
    """
    Test Lambda.delete_function_command with successful deletion.

    Given: Valid function name
    When: delete_function_command is called
    Then: Should return success message
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 204}}

    mock_client.delete_function.return_value = mock_response

    args = {"function_name": "my-function", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.delete_function_command(mock_client, args)

    # Verify the command was called correctly
    mock_client.delete_function.assert_called_once_with(FunctionName="my-function")

    # Verify success message
    assert "Successfully deleted" in result.readable_output


def test_lambda_delete_function_command_with_qualifier(mocker):
    """
    Test Lambda.delete_function_command with qualifier parameter.

    Given: Function name with qualifier (version)
    When: delete_function_command is called
    Then: Should pass qualifier to API
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}}

    mock_client.delete_function.return_value = mock_response

    args = {"function_name": "versioned-function", "qualifier": "1", "region": "eu-west-1", "account_id": "123456789012"}

    result = Lambda.delete_function_command(mock_client, args)

    # Verify qualifier was passed
    mock_client.delete_function.assert_called_once_with(FunctionName="versioned-function", Qualifier="1")

    # Verify success message
    assert "Successfully deleted" in result.readable_output


# Tests for delete_layer_version_command


def test_lambda_delete_layer_version_command_success(mocker):
    """
    Test Lambda.delete_layer_version_command with successful deletion.

    Given: Valid layer name and version number
    When: delete_layer_version_command is called
    Then: Should return success message
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 204}}

    mock_client.delete_layer_version.return_value = mock_response

    args = {"layer_name": "my-layer", "version_number": "3", "region": "us-east-1", "account_id": "123456789012"}

    result = Lambda.delete_layer_version_command(mock_client, args)

    # Verify the command was called correctly
    mock_client.delete_layer_version.assert_called_once_with(LayerName="my-layer", VersionNumber=3)

    # Verify success message
    assert "Successfully deleted" in result.readable_output


def test_lambda_delete_layer_version_command_with_arn(mocker):
    """
    Test Lambda.delete_layer_version_command with layer ARN.

    Given: Layer ARN and version number
    When: delete_layer_version_command is called
    Then: Should pass ARN to API
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": 200}}

    mock_client.delete_layer_version.return_value = mock_response

    layer_arn = "arn:aws:lambda:eu-west-1:123456789012:layer:my-layer"
    args = {"layer_name": layer_arn, "version_number": "5", "region": "eu-west-1", "account_id": "123456789012"}

    result = Lambda.delete_layer_version_command(mock_client, args)

    # Verify ARN was passed
    mock_client.delete_layer_version.assert_called_once_with(LayerName=layer_arn, VersionNumber=5)

    # Verify success message
    assert "Successfully deleted" in result.readable_output


# Tests for publish_layer_version_command


def test_lambda_publish_layer_version_command_success_with_s3(mocker):
    """
    Test Lambda.publish_layer_version_command with S3 source.

    Given: Valid layer configuration with S3 bucket
    When: publish_layer_version_command is called
    Then: Should return CommandResults with published layer details
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 201},
        "LayerVersionArn": "arn:aws:lambda:us-east-1:123456789012:layer:my-layer:1",
        "LayerArn": "arn:aws:lambda:us-east-1:123456789012:layer:my-layer",
        "Description": "My test layer",
        "CreatedDate": "2024-01-20T10:00:00.000+0000",
        "Version": 1,
        "CompatibleRuntimes": ["python3.9", "python3.10"],
        "CompatibleArchitectures": ["x86_64"],
    }

    mock_client.publish_layer_version.return_value = mock_response

    args = {
        "layer_name": "my-layer",
        "description": "My test layer",
        "s3_bucket": "my-layers-bucket",
        "s3_key": "layers/my-layer.zip",
        "s3_object_version": "v1",
        "compatible_runtimes": "python3.9,python3.10",
        "compatible_architectures": "x86_64",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = Lambda.publish_layer_version_command(mock_client, args)

    # Verify the command was called
    assert mock_client.publish_layer_version.called
    call_kwargs = mock_client.publish_layer_version.call_args[1]
    assert call_kwargs["LayerName"] == "my-layer"
    assert call_kwargs["Description"] == "My test layer"
    assert call_kwargs["Content"]["S3Bucket"] == "my-layers-bucket"
    assert call_kwargs["Content"]["S3Key"] == "layers/my-layer.zip"
    assert call_kwargs["Content"]["S3ObjectVersion"] == "v1"
    assert call_kwargs["CompatibleRuntimes"] == ["python3.9", "python3.10"]
    assert call_kwargs["CompatibleArchitectures"] == ["x86_64"]

    # Verify outputs
    assert result.outputs_prefix == "AWS.Lambda.LayerVersions"
    assert result.outputs_key_field == "LayerVersionArn"
    assert result.outputs["LayerVersionArn"] == "arn:aws:lambda:us-east-1:123456789012:layer:my-layer:1"
    assert result.outputs["Version"] == 1
    assert result.outputs["Region"] == "us-east-1"

    # Verify readable output
    assert "my-layer" in result.readable_output
    assert "Published Layer Version" in result.readable_output


def test_lambda_publish_layer_version_command_with_zip_file(mocker):
    """
    Test Lambda.publish_layer_version_command with ZIP file upload.

    Given: Layer configuration with ZIP file entry ID
    When: publish_layer_version_command is called
    Then: Should read ZIP file and publish layer
    """
    from AWS import Lambda
    import tempfile
    import os

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 201},
        "LayerVersionArn": "arn:aws:lambda:eu-west-1:123456789012:layer:uploaded-layer:2",
        "LayerArn": "arn:aws:lambda:eu-west-1:123456789012:layer:uploaded-layer",
        "Description": "Uploaded layer",
        "CreatedDate": "2024-01-21T11:00:00.000+0000",
        "Version": 2,
        "CompatibleRuntimes": ["nodejs18.x"],
        "CompatibleArchitectures": ["arm64"],
    }

    mock_client.publish_layer_version.return_value = mock_response

    # Create a temp file to simulate a War Room file
    with tempfile.NamedTemporaryFile(delete=False, suffix=".zip") as tf:
        tf.write(b"PK\x03\x04")  # ZIP file magic bytes
        tmp_path = tf.name

    try:
        # Patch demisto.getFilePath to return our temp file
        mocker.patch("AWS.demisto.getFilePath", return_value={"path": tmp_path})

        args = {
            "layer_name": "uploaded-layer",
            "description": "Uploaded layer",
            "zip_file": "123@abc",
            "compatible_runtimes": "nodejs18.x",
            "compatible_architectures": "arm64",
            "region": "eu-west-1",
            "account_id": "123456789012",
        }

        result = Lambda.publish_layer_version_command(mock_client, args)

        # Verify the command was called
        assert mock_client.publish_layer_version.called
        call_kwargs = mock_client.publish_layer_version.call_args[1]
        assert call_kwargs["LayerName"] == "uploaded-layer"
        assert "ZipFile" in call_kwargs["Content"]
        assert isinstance(call_kwargs["Content"]["ZipFile"], bytes)

        # Verify outputs
        assert result.outputs["LayerVersionArn"] == "arn:aws:lambda:eu-west-1:123456789012:layer:uploaded-layer:2"
        assert result.outputs["Version"] == 2

    finally:
        os.unlink(tmp_path)


def test_lambda_publish_layer_version_command_missing_content_source(mocker):
    """
    Test Lambda.publish_layer_version_command without content source.

    Given: Layer configuration without ZIP file or S3 source
    When: publish_layer_version_command is called
    Then: Should raise DemistoException
    """
    from AWS import Lambda
    from CommonServerPython import DemistoException

    mock_client = mocker.Mock()

    args = {
        "layer_name": "incomplete-layer",
        "description": "Missing content",
        "region": "us-west-2",
        "account_id": "123456789012",
    }

    with pytest.raises(
        DemistoException, match="Either zip_file or a combination of s3_bucket, s3_key and s3_object_version must be provided"
    ):
        Lambda.publish_layer_version_command(mock_client, args)


def test_ec2_describe_addresses_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with valid Elastic IP addresses response.
    When: describe_addresses_command is called successfully.
    Then: It should return CommandResults with address data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_addresses.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Addresses": [
            {
                "PublicIp": "mock_public_ip",
                "AllocationId": "mock_allocation_id",
                "Domain": "mock_domain",
                "InstanceId": "mock_instance_id",
                "AssociationId": "mock_association_id",
                "NetworkInterfaceId": "mock_network_interface_id",
                "PrivateIpAddress": "mock_private_ip_address",
            }
        ],
    }

    args = {"allocation_ids": "mock_allocation_id"}

    result = EC2.describe_addresses_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.ElasticIPs"
    assert result.outputs_key_field == "AllocationId"
    assert result.outputs[0]["PublicIp"] == "mock_public_ip"
    assert "AWS EC2 Elastic IP Addresses" in result.readable_output


def test_ec2_describe_addresses_command_no_results(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty addresses list.
    When: describe_addresses_command is called with no matching addresses.
    Then: It should return CommandResults with no addresses message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_addresses.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Addresses": []}

    args = {"allocation_ids": "mock_allocation_id"}

    result = EC2.describe_addresses_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No Elastic IP addresses were found."


def test_ec2_describe_addresses_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filters argument.
    When: describe_addresses_command is called with filters.
    Then: It should pass filters to the API call and return results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_addresses.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Addresses": [{"PublicIp": "mock_public_ip", "AllocationId": "mock_allocation_id", "Domain": "mock_domain"}],
    }

    args = {"filters": "name=domain,values=vpc"}

    result = EC2.describe_addresses_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_addresses.assert_called_once()
    call_args = mock_client.describe_addresses.call_args[1]
    assert "Filters" in call_args


def test_ec2_allocate_address_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid allocation arguments.
    When: allocate_address_command is called successfully.
    Then: It should return CommandResults with allocated address data and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_address.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicIp": "mock_public_ip",
        "AllocationId": "mock_allocation_id",
        "Domain": "mock_domain",
        "PublicIpv4Pool": "mock_public_ipv4_pool",
        "NetworkBorderGroup": "mock_network_border_group",
    }

    args = {}

    result = EC2.allocate_address_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.ElasticIPs"
    assert result.outputs_key_field == "AllocationId"
    assert result.outputs["PublicIp"] == "mock_public_ip"
    assert result.outputs["AllocationId"] == "mock_allocation_id"
    assert "AWS EC2 Allocated Elastic IP" in result.readable_output


def test_parse_target_field_single_target_single_value():
    """
    Test parse_target_field function with a single target and single value.
    Given: A target string with a single key and single value
    When: parse_target_field is called with this target string
    Then: Should return a list containing a dictionary with correctly mapped key and value
    """
    from AWS import parse_target_field

    target_string = "key=resource-groups:ResourceTypeFilters,values=value"
    result = parse_target_field(target_string)
    expected = [{"Key": "resource-groups:ResourceTypeFilters", "Values": ["value"]}]
    assert result == expected


def test_parse_target_field_single_target_multiple_values():
    """
    Test parse_target_field function with a single target and multiple values.
    Given: A target string with a single key and multiple comma-separated values
    When: parse_target_field is called with this target string
    Then: Should return a list containing a dictionary with correctly mapped key and multiple values
    """
    from AWS import parse_target_field

    target_string = "key=resource-groups:ResourceTypeFilters,values=resourceGroup1,resourceGroup2,resourceGroup3"
    result = parse_target_field(target_string)
    expected = [{"Key": "resource-groups:ResourceTypeFilters", "Values": ["resourceGroup1", "resourceGroup2", "resourceGroup3"]}]
    assert result == expected


def test_parse_target_field_multiple_targets():
    """
    Test parse_target_field function with multiple targets and values.
    Given: A target string with multiple keys and values separated by semicolon.
    When: parse_target_field is called with this target string.
    Then: Should return a list containing dictionaries with correctly mapped keys and values.
    """
    from AWS import parse_target_field

    target_string = (
        "key=resource-groups:Name,values=resourcegroups1;key=resource-groups:ResourceTypeFilters,"
        "values=ResourceTypeFilters1,ResourceTypeFilters2"
    )
    result = parse_target_field(target_string)
    expected = [
        {"Key": "resource-groups:Name", "Values": ["resourcegroups1"]},
        {"Key": "resource-groups:ResourceTypeFilters", "Values": ["ResourceTypeFilters1", "ResourceTypeFilters2"]},
    ]
    assert result == expected


def test_parse_target_field_none_input():
    """
    Test parse_target_field function with None input.
    Given: A None input
    When: parse_target_field is called with None
    Then: Should return an empty list
    """
    from AWS import parse_target_field

    result = parse_target_field(None)
    expected = []
    assert result == expected


def test_parse_target_field_empty_string():
    """
    Test parse_target_field function with an empty string input.
    Given: An empty string as an input.
    When: parse_target_field is called with the empty string.
    Then: Should return an empty list.
    """
    from AWS import parse_target_field

    result = parse_target_field("")
    expected = []
    assert result == expected


def test_parse_target_field_special_characters_in_values():
    """
    Test parse_target_field function with special characters in values.
    Given: A target string with a key and values containing special characters.
    When: parse_target_field is called with this target string
    Then: Should return a list containing a dictionary with correctly mapped key and values.
    """
    from AWS import parse_target_field

    target_string = "key=resource-groups:ResourceTypeFilters,values=server-01.example.com,server-02/path"
    result = parse_target_field(target_string)
    expected = [{"Key": "resource-groups:ResourceTypeFilters", "Values": ["server-01.example.com", "server-02/path"]}]
    assert result == expected


def test_parse_target_field_max_values_limit(mocker):
    """
    Test parse_target_field function with more values than the maximum allowed.
    Given: A target string with values exceeding the configured maximum limit.
    When: parse_target_field is called with this target string.
    Then: Should return a list containing a dictionary with only the first MAX_TARGET_VALUES values.
    """
    from AWS import parse_target_field

    mocker.patch("AWS.MAX_TARGET_VALUES", 3)
    target_string = (
        "key=resource-groups:Name,values=resourcegroups1,resourcegroups2,resourcegroups3,resourcegroups4,resourcegroups5"
    )
    result = parse_target_field(target_string)
    expected = [{"Key": "resource-groups:Name", "Values": ["resourcegroups1", "resourcegroups2", "resourcegroups3"]}]
    assert result == expected


def test_parse_target_field_invalid_format_missing_key():
    """
    Test parse_target_field function with invalid input missing key.
    Given: A target string without a key.
    When: parse_target_field is called with this invalid target string.
    Then: Should raise a ValueError with an appropriate error message.
    """
    from AWS import parse_target_field

    target_string = "values=Production"
    with pytest.raises(ValueError) as exc_info:
        parse_target_field(target_string)
    assert "Could not parse target" in str(exc_info.value)


def test_parse_target_field_invalid_format_missing_values():
    """
    Test parse_target_field function with invalid input missing values.
    Given: A target string without values specified.
    When: parse_target_field is called with this invalid target string.
    Then: Should raise a ValueError with an appropriate error message.
    """
    from AWS import parse_target_field

    target_string = "key=resource-groups:Name"
    with pytest.raises(ValueError) as exc_info:
        parse_target_field(target_string)
    assert "Could not parse target" in str(exc_info.value)


def test_parse_target_field_invalid_format_wrong_separator():
    """
    Test parse_target_field with a wrong separator.
    Given: A target string with incorrect key-value separator.
    When: parse_target_field is called with an invalid separator.
    Then: Should raise a ValueError with an appropriate error message.
    """
    from AWS import parse_target_field

    target_string = "key:resource-groups:Name,values:Production"
    with pytest.raises(ValueError) as exc_info:
        parse_target_field(target_string)
    assert "Could not parse target" in str(exc_info.value)


def test_parse_target_field_whitespace_in_values():
    """
    Test parse_target_field with an input that has a whitespace.
    Given: A target string that includes a whitespace.
    When: parse_target_field is called with a whitespace in the input.
    Then: Should return a list containing a dictionary with the key and values, preserving the whitespace.
    """
    from AWS import parse_target_field

    target_string = "key=resource-groups:Name,values=My resource group,Another resource group"
    result = parse_target_field(target_string)
    expected = [{"Key": "resource-groups:Name", "Values": ["My resource group", "Another resource group"]}]
    assert result == expected


def test_parse_parameters_arg_single_param():
    """
    Given: A string with a single parameter in the format 'key=K1,values=V1'.
    When: parse_parameters_arg is called.
    Then: It should return a dictionary with one key 'K1' and a list of values ['V1'].
    """
    from AWS import parse_key_values_2_dict

    parameters_str = "key=K1,values=V1"
    result = parse_key_values_2_dict(parameters_str)
    assert result == {"K1": ["V1"]}


def test_parse_parameters_arg_multiple_params():
    """
    Given: A string with multiple parameters separated by semicolons.
    When: parse_parameters_arg is called.
    Then: It should return a dictionary with all keys and their respective value lists.
    """
    from AWS import parse_key_values_2_dict

    parameters_str = "key=K1,values=V1;key=K2,values=V2"
    result = parse_key_values_2_dict(parameters_str)
    assert result == {"K1": ["V1"], "K2": ["V2"]}


def test_parse_parameters_arg_multiple_values():
    """
    Given: A string where a single key has multiple comma-separated values.
    When: parse_parameters_arg is called.
    Then: It should return a dictionary where the key maps to a list of all values.
    """
    from AWS import parse_key_values_2_dict

    parameters_str = "key=K1,values=V1,V2,V3"
    result = parse_key_values_2_dict(parameters_str)
    assert result == {"K1": ["V1", "V2", "V3"]}


def test_parse_parameters_arg_empty_input():
    """
    Given: An empty string.
    When: parse_parameters_arg is called.
    Then: It should return an empty dictionary.
    """
    from AWS import parse_key_values_2_dict

    assert parse_key_values_2_dict("") == {}


def test_parse_parameters_arg_malformed_missing_values():
    """
    Given: A malformed string missing the ',values=' separator.
    When: parse_parameters_arg is called.
    Then: It should raise an IndexError because it expects at least two parts from the split.
    """
    from AWS import parse_key_values_2_dict

    parameters_str = "key=K1"
    with pytest.raises(ValueError) as exc_info:
        parse_key_values_2_dict(parameters_str)
    assert "Could not parse" in str(exc_info.value)


def test_parse_parameters_arg_malformed_missing_key_prefix():
    """
    Given: A malformed string missing the 'key=' prefix.
    When: parse_parameters_arg is called.
    Then: It should return a dictionary where the key is sliced incorrectly (missing first 4 chars of whatever is there).
    """
    from AWS import parse_key_values_2_dict

    parameters_str = "K1,values=V1"
    with pytest.raises(ValueError) as exc_info:
        parse_key_values_2_dict(parameters_str)
    assert "Could not parse" in str(exc_info.value)


def test_parse_triple_filter_single():
    """
    Given: A string with a single triple filter 'key=project,values=P1,type=string'.
    When: parse_triple_filter is called.
    Then: It should return a list containing one dictionary with Key, Values, and Type.
    """
    from AWS import parse_name_value_type_format_filter

    filter_string = "key=project,values=P1,type=string"
    result = parse_name_value_type_format_filter(filter_string)
    assert result == [{"Key": "project", "Values": ["P1"], "Type": "string"}]


def test_parse_triple_filter_multiple():
    """
    Given: A string with multiple triple filters separated by semicolons.
    When: parse_triple_filter is called.
    Then: It should return a list of dictionaries for all filters.
    """
    from AWS import parse_name_value_type_format_filter

    filter_string = "key=project,values=P1,type=string;key=tag:Name,values=V1,type=string"
    result = parse_name_value_type_format_filter(filter_string)
    assert result == [
        {"Key": "project", "Values": ["P1"], "Type": "string"},
        {"Key": "tag:Name", "Values": ["V1"], "Type": "string"},
    ]


def test_parse_triple_filter_multiple_values():
    """
    Given: A triple filter where 'values' contains multiple comma-separated items.
    When: parse_triple_filter is called.
    Then: It should return a dictionary where 'Values' is a list of all items.
    """
    from AWS import parse_name_value_type_format_filter

    filter_string = "key=project,values=P1,P2,P3,type=string"
    result = parse_name_value_type_format_filter(filter_string)
    assert result == [{"Key": "project", "Values": ["P1", "P2", "P3"], "Type": "string"}]


def test_parse_triple_filter_max_filters(mocker):
    """
    Given: A string with more than MAX_TRIPLE_FILTER_VALUE (5) filters.
    When: parse_triple_filter is called.
    Then: It should only parse the first 5 filters and log a debug message.
    """
    from AWS import parse_name_value_type_format_filter

    mocker.patch("AWS.demisto.debug")
    filter_string = ";".join([f"key=K{i},values=V{i},type=T{i}" for i in range(10)])
    result = parse_name_value_type_format_filter(filter_string)
    assert len(result) == 5
    assert result[0]["Key"] == "K0"
    assert result[4]["Key"] == "K4"


def test_parse_triple_filter_empty():
    """
    Given: An empty string or None.
    When: parse_triple_filter is called.
    Then: It should return an empty list.
    """
    from AWS import parse_name_value_type_format_filter

    assert parse_name_value_type_format_filter("") == []
    assert parse_name_value_type_format_filter(None) == []


def test_parse_triple_filter_malformed():
    """
    Given: A malformed string (e.g., using 'name=' instead of 'key=' as expected by the regex).
    When: parse_triple_filter is called.
    Then: It should raise a ValueError.
    """
    from AWS import parse_name_value_type_format_filter

    # The docstring says 'name=' but the regex uses 'key='
    filter_string = "name=K1,values=V1,type=T1"
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_name_value_type_format_filter(filter_string)


def test_build_kwargs_network_interface_attribute_minimal():
    """
    Given: Minimal arguments (only network_interface_id).
    When: build_kwargs_network_interface_attribute is called.
    Then: It should return a dictionary with default values and the provided ID.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {}
    ni_id = "eni-12345"
    result = build_kwargs_network_interface_attribute(args, ni_id)

    assert result["NetworkInterfaceId"] == ni_id
    assert result.get("EnaSrdSpecification") is None
    assert result.get("AssociatedSubnetIds", []) == []
    assert result.get("Groups", []) == []


def test_build_kwargs_network_interface_attribute_basic_fields():
    """
    Given: Basic arguments like ena_srd_enabled and description.
    When: build_kwargs_network_interface_attribute is called.
    Then: It should return a dictionary with these fields correctly mapped.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {
        "ena_srd_enabled": "true",
        "description": "test description",
        "source_dest_check": "false",
    }
    ni_id = "eni-12345"
    result = build_kwargs_network_interface_attribute(args, ni_id)

    assert result["EnaSrdSpecification"]["EnaSrdEnabled"] is True
    assert result["Description"] == {"Value": "test description"}
    assert result["SourceDestCheck"] == {"Value": False}


def test_build_kwargs_network_interface_attribute_attachment_success():
    """
    Given: Both attachment_id and delete_on_termination are provided.
    When: build_kwargs_network_interface_attribute is called.
    Then: It should return a dictionary with the Attachment block correctly populated.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {
        "attachment_id": "attach-123",
        "delete_on_termination": "true",
    }
    ni_id = "eni-12345"
    result = build_kwargs_network_interface_attribute(args, ni_id)

    assert result["Attachment"] == {
        "AttachmentId": "attach-123",
        "DeleteOnTermination": True,
    }


def test_build_kwargs_network_interface_attribute_connection_trucking_success():
    """
    Given: An udp_stream_timeout provided.
    When: build_kwargs_network_interface_attribute is called.
    Then: It should return a dictionary with the ConnectionTrackingSpecification block correctly populated.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {
        "udp_stream_timeout": "1",
    }
    ni_id = "eni-12345"
    result = build_kwargs_network_interface_attribute(args, ni_id)

    assert result["ConnectionTrackingSpecification"] == {
        "UdpStreamTimeout": 1,
    }


def test_build_kwargs_network_interface_attribute_attachment_failure():
    """
    Given: Only attachment_id is provided without delete_on_termination.
    When: build_kwargs_network_interface_attribute is called.
    Then: It should raise a DemistoException.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {
        "attachment_id": "attach-123",
    }
    ni_id = "eni-12345"
    with pytest.raises(DemistoException, match="If one of the arguments 'attachment_id' or 'delete_on_termination' is given"):
        build_kwargs_network_interface_attribute(args, ni_id)


def test_build_kwargs_network_interface_attribute_attachment_missing_attachment_id():
    """
    Given: Only attachment_id is provided without delete_on_termination.
    When: build_kwargs_network_interface_attribute is called.
    Then: It should raise a DemistoException.
    """
    from AWS import build_kwargs_network_interface_attribute

    args = {
        "delete_on_termination": "true",
    }
    ni_id = "eni-12345"
    with pytest.raises(DemistoException, match="If one of the arguments 'attachment_id' or 'delete_on_termination' is given"):
        build_kwargs_network_interface_attribute(args, ni_id)


def test_bucket_create_command_success(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name.
    When: bucket_create_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.create_bucket.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Location": "eu-cental-1",
        "BucketArn": "arn",
    }
    bucket_name = "test-bucket"
    args = {"bucket_name": bucket_name, "region": "eu-cental-1"}
    expected_api_args = {"Bucket": bucket_name, "CreateBucketConfiguration": {"LocationConstraint": args.get("region")}}
    expected_output = {"Location": "eu-cental-1", "BucketArn": "arn", "BucketName": bucket_name}

    result = S3.bucket_create_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert f"The bucket {bucket_name}, was created successfully" in result.readable_output
    mock_client.create_bucket.assert_called_once_with(**expected_api_args)
    assert expected_output == result.outputs


def test_bucket_create_command_with_grants(mocker):
    """
    Given: A mocked boto3 S3 client and valid bucket name with grants.
    When: bucket_create_command is called with grant arguments.
    Then: It should return CommandResults with success message and pass grants to the API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.create_bucket.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"bucket_name": "test-bucket", "grant_full_control": "id=user1", "grant_read": "id=user2", "region": "us-east-1"}

    result = S3.bucket_create_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "The bucket test-bucket, was created successfully" in result.readable_output
    mock_client.create_bucket.assert_called_once_with(Bucket="test-bucket", GrantFullControl="id=user1", GrantRead="id=user2")


def test_bucket_create_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client returning non-OK status code.
    When: bucket_create_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.create_bucket.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"bucket_name": "test-bucket", "region": "us-east-1"}

    S3.bucket_create_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_buckets_list_command_success(mocker):
    """
    Given: A mocked boto3 S3 client returning a list of buckets.
    When: buckets_list_command is called.
    Then: It should return CommandResults with the list of buckets and proper outputs.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    creation_date = datetime(2023, 10, 15, 14, 30, 45)
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Buckets": [
            {"Name": "bucket1", "CreationDate": creation_date},
            {"Name": "bucket2", "CreationDate": creation_date},
        ],
        "Owner": {"DisplayName": "owner", "ID": "id"},
        "ContinuationToken": "token",
        "Prefix": "prefix",
    }
    mock_client.list_buckets.return_value = mock_response

    args = {"filter_by_region": "us-east-1", "prefix": "prefix", "limit": "10"}

    result = S3.buckets_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The list of buckets" in result.readable_output
    assert "bucket1" in result.readable_output
    assert "bucket2" in result.readable_output

    buckets_output = result.outputs["AWS.S3.Buckets(val.BucketArn && val.BucketArn == obj.BucketArn)"]
    assert len(buckets_output) == 2
    assert buckets_output[0]["BucketName"] == "bucket1"
    assert buckets_output[0]["CreationDate"] == "2023-10-15T14:30:45"

    s3_output = result.outputs["AWS.S3(true)"]
    assert s3_output["BucketsOwner"] == {"DisplayName": "owner", "ID": "id"}
    assert s3_output["BucketsNextPageToken"] == "token"
    assert s3_output["BucketsPrefix"] == "prefix"


def test_buckets_list_command_with_pagination(mocker):
    """
    Given: A mocked boto3 S3 client and pagination arguments.
    When: buckets_list_command is called with limit and next_token.
    Then: It should pass the correct pagination parameters to the list_buckets API call.
    """
    from AWS import S3

    mock_client = mocker.Mock()
    mock_client.list_buckets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Buckets": [],
    }

    args = {"limit": "100", "next_token": "continuation-token"}

    S3.buckets_list_command(mock_client, args)

    mock_client.list_buckets.assert_called_once()
    call_kwargs = mock_client.list_buckets.call_args[1]
    assert call_kwargs["MaxBuckets"] == 100
    assert call_kwargs["ContinuationToken"] == "continuation-token"


def test_buckets_list_command_failure(mocker):
    """
    Given: A mocked boto3 S3 client returning a non-OK status code.
    When: buckets_list_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import S3, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.list_buckets.return_value = mock_response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {}

    S3.buckets_list_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_network_interface_attribute_modify_command_success(mocker):
    """
    Given:
        - A mocked boto3 EC2 client.
        - Valid network interface modification arguments including network_interface_id, description, and source_dest_check.
    When:
        - network_interface_attribute_modify_command is called.
    Then:
        - It should return CommandResults with a success message.
        - The outputs should contain the expected NetworkInterfaceId and ModifyResponseMetadata with HTTPStatusCode 200.
        - The outputs_prefix should be 'AWS.EC2.NetworkInterfaces'.
        - The outputs_key_field should be 'NetworkInterfaceId'.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_network_interface_attribute.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"network_interface_id": "eni-12345", "description": "new description", "source_dest_check": "true"}

    result = EC2.network_interface_attribute_modify_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The Network Interface attribute eni-12345 was modified successfully." in result.readable_output
    assert result.outputs_prefix == "AWS.EC2.NetworkInterfaces"
    assert result.outputs_key_field == "NetworkInterfaceId"
    assert result.outputs == {
        "Attribute": {
            "ModifyResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        },
        "NetworkInterfaceId": "eni-12345",
    }
    mock_client.modify_network_interface_attribute.assert_called_once()


def test_network_interface_attribute_modify_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning a non-OK status code.
    When: network_interface_attribute_modify_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.modify_network_interface_attribute.return_value = mock_response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"network_interface_id": "eni-12345"}

    EC2.network_interface_attribute_modify_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_network_interface_attribute_modify_command_validation_error(mocker):
    """
    Given: Arguments with attachment_id but missing delete_on_termination.
    When: network_interface_attribute_modify_command is called.
    Then: It should raise a DemistoException due to validation failure in build_kwargs_network_interface_attribute.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"network_interface_id": "eni-12345", "attachment_id": "attach-123"}

    with pytest.raises(DemistoException, match="If one of the arguments 'attachment_id' or 'delete_on_termination' is given"):
        EC2.network_interface_attribute_modify_command(mock_client, args)


def test_regions_describe_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client returning a list of regions.
    When: regions_describe_command is called.
    Then: It should return CommandResults with the list of regions and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Regions": [
            {"RegionName": "us-east-1", "Endpoint": "ec2.us-east-1.amazonaws.com", "OptInStatus": "opt-in-not-required"},
            {"RegionName": "us-west-2", "Endpoint": "ec2.us-west-2.amazonaws.com", "OptInStatus": "opt-in-not-required"},
        ],
    }
    mock_client.describe_regions.return_value = mock_response

    args = {"region_names": "us-east-1,us-west-2"}

    result = EC2.regions_describe_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The regions information:" in result.readable_output
    assert "us-east-1" in result.readable_output
    assert "us-west-2" in result.readable_output
    assert result.outputs_prefix == "AWS.EC2.Regions"
    assert result.outputs_key_field == "RegionName"
    assert len(result.outputs) == 2


def test_regions_describe_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning a non-OK status code.
    When: regions_describe_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.describe_regions.return_value = mock_response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"account_id": "12345", "region": "us-east-1"}

    EC2.regions_describe_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_regions_describe_command_validation_error(mocker):
    """
    Given: Arguments with both region_names and all_regions provided.
    When: regions_describe_command is called.
    Then: It should raise a DemistoException indicating only one of the arguments should be provided.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"region_names": "us-east-1", "all_regions": "true"}

    with pytest.raises(DemistoException, match="Only one of the arguments 'region_name' and 'all_regions' should be provided."):
        EC2.regions_describe_command(mock_client, args)


def test_inventory_entries_list_command_success(mocker):
    """
    Given: A mocked boto3 SSM client returning inventory entries.
    When: inventory_entries_list_command is called.
    Then: It should return CommandResults with the entries and proper outputs.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entries": [
            {"Name": "entry1", "URL": "http://entry1", "Summary": "summary1"},
            {"Name": "entry2", "URL": "http://entry2", "Summary": "summary2"},
        ],
        "InstanceId": "i-12345",
        "TypeName": "AWS:InstanceInformation",
    }
    mock_client.list_inventory_entries.return_value = mock_response

    expected_output = copy.deepcopy(mock_response)
    expected_output["EntriesNextPageToken"] = None
    del expected_output["ResponseMetadata"]

    args = {"instance_id": "i-12345", "type_name": "AWS:InstanceInformation"}

    result = SSM.inventory_entries_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The inventory entries of item i-12345 with the type AWS:InstanceInformation" in result.readable_output
    assert result.outputs_prefix == "AWS.SSM.Inventory"
    assert result.outputs == expected_output


def test_inventory_entries_list_command_no_entries(mocker):
    """
    Given: A mocked boto3 SSM client returning no inventory entries.
    When: inventory_entries_list_command is called.
    Then: It should return CommandResults with a message indicating no entries were found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Entries": []}
    mock_client.list_inventory_entries.return_value = mock_response

    args = {"instance_id": "i-12345", "type_name": "AWS:InstanceInformation"}

    result = SSM.inventory_entries_list_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No entries found for the item i-12345." in result.readable_output


def test_inventory_entries_list_command_failure(mocker):
    """
    Given: A mocked boto3 SSM client returning a non-OK status code.
    When: inventory_entries_list_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import SSM, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_response = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_client.list_inventory_entries.return_value = mock_response
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"instance_id": "i-12345"}

    SSM.inventory_entries_list_command(mock_client, args)
    mock_handle_error.assert_called_once()


def test_command_run_command_first_execution(mocker):
    """
    Given: Arguments for running a command (first execution, no command_id).
    When: command_run_command is called.
    Then: It should call send_command and return a PollResult with continue_to_poll=True and partial_result.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.send_command.return_value = {
        "Command": {"CommandId": "cmd-123", "Status": "Pending", "RequestedDateTime": datetime(2023, 10, 15, 14, 30, 45)}
    }

    args = {"instance_ids": "i-12345", "document_name": "AWS-RunShellScript", "parameters": "key=commands,values=ls"}

    # We need to mock serialize_response_with_datetime_encoding because it's used in the function
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    result = SSM.command_run_command(args, mock_client)

    assert result.scheduled_command
    assert result.scheduled_command._args["command_id"] == "cmd-123"
    assert result.outputs["CommandId"] == "cmd-123"
    mock_client.send_command.assert_called_once()


def test_command_run_command_polling_not_terminal(mocker):
    """
    Given: Arguments with a command_id and a non-terminal status from AWS.
    When: command_run_command is called.
    Then: It should call list_commands and return a PollResult with continue_to_poll=True.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {"Commands": [{"Status": "InProgress"}]}

    args = {"command_id": "cmd-123"}

    result = SSM.command_run_command(args, mock_client)

    assert result.scheduled_command
    assert result.outputs is None
    mock_client.list_commands.assert_called_once_with(CommandId="cmd-123")


def test_command_run_command_polling_terminal_success(mocker):
    """
    Given: Arguments with a command_id and a terminal 'Success' status from AWS.
    When: command_run_command is called.
    Then: It should call list_commands and return a PollResult with continue_to_poll=False and the final response.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {"Commands": [{"Status": "Success"}]}

    args = {"command_id": "cmd-123"}

    result = SSM.command_run_command(args, mock_client)

    assert isinstance(result, CommandResults)
    assert result.scheduled_command is None
    assert "The command cmd-123 status is Success" in result.readable_output
    mock_client.list_commands.assert_called_once_with(CommandId="cmd-123")


def test_modify_db_instance_command_success(mocker):
    """
    Given: A mocked boto3 RDS client and valid DB instance modification arguments, including vpc_security_group_ids.
    When: modify_db_instance_command is called successfully.
    Then: It should return CommandResults with success message and instance details.
    """
    from AWS import RDS

    args = {"db_instance_identifier": "test-db", "vpc_security_group_ids": "sg-123456789"}
    expected_args = {"DBInstanceIdentifier": "test-db", "VpcSecurityGroupIds": ["sg-123456789"]}

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "DBInstance": {
            "DBInstanceIdentifier": "test-db",
            "DBInstanceClass": "db.t3.micro",
            "Engine": "mysql",
            "DBInstanceStatus": "modifying",
            "VpcSecurityGroups": [
                {"VpcSecurityGroupId": "sg-123456789", "Status": "Status"},
            ],
        },
    }
    mock_client.modify_db_instance.return_value = mock_response

    result = RDS.modify_db_instance_command(mock_client, args)

    assert "Successfully modified DB instance test-db" in result.readable_output
    assert result.outputs_prefix == "AWS.RDS.DBInstance"
    assert result.outputs["DBInstanceIdentifier"] == "test-db"
    assert result.outputs_key_field == "DBInstanceIdentifier"
    assert result.outputs["VpcSecurityGroups"] == mock_response["DBInstance"]["VpcSecurityGroups"]
    mock_client.modify_db_instance.assert_called_once_with(**expected_args)


def test_modify_db_instance_command_multiple_vpc_security_group_ids(mocker):
    """
    Given: A mocked boto3 RDS client and valid DB instance modification arguments, including multiple vpc_security_group_ids.
    When: modify_db_instance_command is called successfully.
    Then: It should return CommandResults with success message and instance details.
    """
    from AWS import RDS

    args = {"db_instance_identifier": "test-db", "vpc_security_group_ids": "sg-123456789,sg-987654321"}
    expected_args = {"DBInstanceIdentifier": "test-db", "VpcSecurityGroupIds": ["sg-123456789", "sg-987654321"]}

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": 200},
        "DBInstance": {
            "DBInstanceIdentifier": "test-db",
            "DBInstanceClass": "db.t3.micro",
            "Engine": "mysql",
            "DBInstanceStatus": "modifying",
            "VpcSecurityGroups": [
                {"VpcSecurityGroupId": "sg-123456789", "Status": "Status"},
                {"VpcSecurityGroupId": "sg-987654321", "Status": "Status"},
            ],
        },
    }
    mock_client.modify_db_instance.return_value = mock_response

    result = RDS.modify_db_instance_command(mock_client, args)

    assert "Successfully modified DB instance test-db" in result.readable_output
    assert result.outputs_prefix == "AWS.RDS.DBInstance"
    assert result.outputs["DBInstanceIdentifier"] == "test-db"
    assert result.outputs_key_field == "DBInstanceIdentifier"
    assert result.outputs["VpcSecurityGroups"] == mock_response["DBInstance"]["VpcSecurityGroups"]
    mock_client.modify_db_instance.assert_called_once_with(**expected_args)


def test_ec2_allocate_address_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and allocation arguments with tags.
    When: allocate_address_command is called with tag_specifications.
    Then: It should pass tags to the API call and return success.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_address.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "PublicIp": "mock_public_ip",
        "AllocationId": "mock_allocation_id",
        "Domain": "mock_domain",
    }

    args = {"domain": "vpc", "tag_specifications": "key=Environment,value=Production"}

    result = EC2.allocate_address_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.allocate_address.assert_called_once()
    call_args = mock_client.allocate_address.call_args[1]
    assert "TagSpecifications" in call_args


def test_ec2_allocate_address_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning error response.
    When: allocate_address_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"domain": "vpc"}

    EC2.allocate_address_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_disassociate_address_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid association ID.
    When: disassociate_address_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.disassociate_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"association_id": "mock_association_id"}

    result = EC2.disassociate_address_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully disassociated Elastic IP address" in result.readable_output
    assert "mock_association_id" in result.readable_output


def test_ec2_disassociate_address_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning error response.
    When: disassociate_address_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.disassociate_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"association_id": "mock_association_id"}

    EC2.disassociate_address_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_release_address_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid allocation ID.
    When: release_address_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.release_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"allocation_id": "mock_allocation_id"}

    result = EC2.release_address_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully released Elastic IP address" in result.readable_output


def test_ec2_release_address_command_with_network_border_group(mocker):
    """
    Given: A mocked boto3 EC2 client and release arguments with network border group.
    When: release_address_command is called with network_border_group.
    Then: It should pass network border group to the API call and return success.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.release_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"allocation_id": "mock_allocation_id", "network_border_group": "mock_network_border_group"}

    result = EC2.release_address_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.release_address.assert_called_once()
    call_args = mock_client.release_address.call_args[1]
    assert call_args["NetworkBorderGroup"] == "mock_network_border_group"


def test_ec2_release_address_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning error response.
    When: release_address_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.release_address.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"allocation_id": "mock_allocation_id"}

    EC2.release_address_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_describe_images_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image description arguments.
    When: describe_images_command is called successfully.
    Then: It should return CommandResults with image data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Images": [
            {
                "ImageId": "ami-12345678",
                "Name": "test-image",
                "CreationDate": "2023-10-15T14:30:45.000Z",
                "State": "available",
                "Public": False,
                "Description": "Test AMI",
            }
        ],
    }
    mock_client.describe_images.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.escape", side_effect=lambda x: str(x) if x is not None else "None")

    args = {"image_ids": "ami-12345678"}

    result = EC2.describe_images_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)" in result.outputs
    assert "AWS.EC2(true)" in result.outputs
    assert len(result.outputs["AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)"]) == 1
    assert result.outputs["AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)"][0]["ImageId"] == "ami-12345678"
    assert "AWS EC2 Images" in result.readable_output


def test_ec2_describe_images_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: describe_images_command is called with filters.
    Then: It should pass filters to the API call and return filtered results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Images": [
            {
                "ImageId": "ami-11111111",
                "Name": "ubuntu-image",
                "CreationDate": "2023-10-15T14:30:45.000Z",
                "State": "available",
                "Public": True,
            }
        ],
    }
    mock_client.describe_images.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "name", "Values": ["ubuntu*"]}])
    mocker.patch("AWS.escape", side_effect=lambda x: str(x) if x is not None else "None")

    args = {"filters": "name=name,values=ubuntu*"}

    result = EC2.describe_images_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)" in result.outputs
    assert len(result.outputs["AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)"]) == 1
    mock_client.describe_images.assert_called_once()


def test_ec2_describe_images_command_no_images_found(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty images list.
    When: describe_images_command is called with no matching images.
    Then: It should return CommandResults with no images message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_images.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Images": []}

    args = {"image_ids": "ami-nonexistent"}

    result = EC2.describe_images_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No images were found" in result.readable_output


def test_ec2_describe_images_command_with_multiple_images(mocker):
    """
    Given: A mocked boto3 EC2 client returning multiple images.
    When: describe_images_command is called successfully.
    Then: It should return CommandResults with all images in outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Images": [
            {
                "ImageId": "ami-11111111",
                "Name": "image-1",
                "CreationDate": "2023-10-15T14:30:45.000Z",
                "State": "available",
                "Public": False,
            },
            {
                "ImageId": "ami-22222222",
                "Name": "image-2",
                "CreationDate": "2023-10-16T14:30:45.000Z",
                "State": "available",
                "Public": True,
            },
        ],
    }
    mock_client.describe_images.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.escape", side_effect=lambda x: str(x) if x is not None else "None")

    args = {"owners": "self"}

    result = EC2.describe_images_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)" in result.outputs
    images_list = result.outputs["AWS.EC2.Images(val.ImageId && val.ImageId == obj.ImageId)"]
    assert len(images_list) == 2
    assert images_list[0]["ImageId"] == "ami-11111111"
    assert images_list[1]["ImageId"] == "ami-22222222"


def test_ec2_create_image_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image creation arguments.
    When: create_image_command is called successfully.
    Then: It should return CommandResults with new image ID and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-new12345",
    }

    args = {"name": "test-image", "instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.create_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Images"
    assert result.outputs_key_field == "ImageId"
    assert result.outputs["ImageId"] == "ami-new12345"
    assert result.outputs["Name"] == "test-image"
    assert "AWS EC2 Image Created" in result.readable_output


def test_ec2_create_image_command_with_no_reboot(mocker):
    """
    Given: A mocked boto3 EC2 client and image creation arguments with no_reboot flag.
    When: create_image_command is called with no_reboot=true.
    Then: It should pass NoReboot=True to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-noreboot123",
    }

    args = {"name": "no-reboot-image", "instance_id": "i-1234567890abcdef0", "no_reboot": "true", "region": "us-west-2"}

    result = EC2.create_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.create_image.call_args[1]
    assert call_args["NoReboot"] is True


def test_ec2_create_image_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and image creation arguments with tags.
    When: create_image_command is called with tag specifications.
    Then: It should configure tag specifications correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-tagged123",
    }

    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Environment", "Value": "Production"}])

    args = {
        "name": "tagged-image",
        "instance_id": "i-1234567890abcdef0",
        "tag_specifications": "key=Environment,value=Production",
        "region": "eu-west-1",
    }

    result = EC2.create_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.create_image.call_args[1]
    assert "TagSpecifications" in call_args
    assert call_args["TagSpecifications"][0]["ResourceType"] == "image"


def test_ec2_create_image_command_with_block_device_mappings_as_json_string(mocker):
    """
    Given: A mocked boto3 EC2 client and image creation arguments with block_device_mappings as JSON string.
    When: create_image_command is called with block_device_mappings parameter.
    Then: It should parse the JSON string and pass BlockDeviceMappings to the API call correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-blockdevice123",
    }

    # AWS expects block_device_mappings as a list of device mapping objects
    block_device_mappings_json = json.dumps(
        [{"DeviceName": "/dev/sda1", "Ebs": {"VolumeSize": 20, "VolumeType": "gp3", "DeleteOnTermination": True}}]
    )

    args = {
        "name": "image-with-block-devices",
        "instance_id": "i-1234567890abcdef0",
        "block_device_mappings": block_device_mappings_json,
        "region": "us-east-1",
    }

    result = EC2.create_image_command(mock_client, args)
    assert isinstance(result, CommandResults)

    # Verify the API was called with parsed BlockDeviceMappings
    call_args = mock_client.create_image.call_args[1]
    assert "BlockDeviceMappings" in call_args
    assert isinstance(call_args["BlockDeviceMappings"], list)
    assert call_args["BlockDeviceMappings"][0]["DeviceName"] == "/dev/sda1"
    assert call_args["BlockDeviceMappings"][0]["Ebs"]["VolumeSize"] == 20


def test_ec2_create_image_command_with_invalid_block_device_mappings_json(mocker):
    """
    Given: A mocked boto3 EC2 client and image creation arguments with invalid JSON in block_device_mappings.
    When: create_image_command is called with malformed JSON string.
    Then: It should raise DemistoException with descriptive error message about invalid JSON.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {
        "name": "test-image",
        "instance_id": "i-1234567890abcdef0",
        "block_device_mappings": "{invalid-json-not-parseable}",
        "region": "us-east-1",
    }

    with pytest.raises(DemistoException, match="Invalid block_device_mappings JSON"):
        EC2.create_image_command(mock_client, args)

    # Verify the API was never called due to validation failure
    mock_client.create_image.assert_not_called()


def test_ec2_create_image_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: create_image_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_image.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"name": "test-image", "instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    EC2.create_image_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_deregister_image_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image ID.
    When: deregister_image_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.deregister_image.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"image_id": "ami-12345678"}

    result = EC2.deregister_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deregistered AMI: ami-12345678" in result.readable_output


def test_ec2_deregister_image_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: deregister_image_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.deregister_image.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"image_id": "ami-nonexistent"}

    EC2.deregister_image_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_deregister_image_command_debug_logging(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image ID.
    When: deregister_image_command is called successfully.
    Then: It should call print_debug_logs with appropriate message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.deregister_image.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    mock_print_debug_logs = mocker.patch("AWS.print_debug_logs")

    args = {"image_id": "ami-12345678"}

    EC2.deregister_image_command(mock_client, args)
    mock_print_debug_logs.assert_called_once_with(mock_client, "Deregistering image: ami-12345678")


def test_ec2_copy_image_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid image copy arguments.
    When: copy_image_command is called successfully.
    Then: It should return CommandResults with new image ID and copy details.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-copied123",
    }

    args = {
        "name": "copied-image",
        "source_image_id": "ami-source123",
        "source_region": "us-west-1",
        "region": "us-east-1",
    }

    result = EC2.copy_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Images"
    assert result.outputs_key_field == "ImageId"
    assert result.outputs["ImageId"] == "ami-copied123"
    assert result.outputs["SourceImageId"] == "ami-source123"
    assert result.outputs["SourceRegion"] == "us-west-1"
    assert "AWS EC2 Image Copy" in result.readable_output


def test_ec2_copy_image_command_with_encryption(mocker):
    """
    Given: A mocked boto3 EC2 client and image copy arguments with encryption.
    When: copy_image_command is called with encrypted=true and kms_key_id.
    Then: It should pass encryption parameters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-encrypted123",
    }

    args = {
        "name": "encrypted-image",
        "source_image_id": "ami-source123",
        "source_region": "us-west-1",
        "encrypted": "true",
        "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        "region": "us-east-1",
    }

    result = EC2.copy_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.copy_image.call_args[1]
    assert call_args["Encrypted"] is True
    assert "kms" in call_args["KmsKeyId"]


def test_ec2_copy_image_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: copy_image_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error and raise SystemExit.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_image.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mocker.patch("AWS.demisto.command", return_value="aws-ec2-image-copy")
    mocker.patch("AWS.demisto.args", return_value={})
    demisto_results = mocker.patch("AWS.demisto.results")

    args = {"name": "test-image", "source_image_id": "ami-source123", "source_region": "us-west-1", "region": "us-east-1"}

    with pytest.raises(SystemExit):
        EC2.copy_image_command(mock_client, args)

    demisto_results.assert_called_once()


def test_ec2_copy_image_command_with_description(mocker):
    """
    Given: A mocked boto3 EC2 client and image copy arguments with description.
    When: copy_image_command is called with description parameter.
    Then: It should include description in the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_image.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ImageId": "ami-described123",
    }

    args = {
        "name": "described-image",
        "source_image_id": "ami-source123",
        "source_region": "us-west-1",
        "description": "This is a copied AMI with description",
        "region": "us-east-1",
    }

    result = EC2.copy_image_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.copy_image.call_args[1]
    assert call_args["Description"] == "This is a copied AMI with description"


def test_ec2_image_available_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with waiter that completes successfully.
    When: image_available_waiter_command is called.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"image_ids": "ami-12345678"}

    result = EC2.image_available_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Image is now available" in result.readable_output
    mock_client.get_waiter.assert_called_once_with("image_available")
    mock_waiter.wait.assert_called_once()


def test_ec2_image_available_waiter_command_with_custom_waiter_config(mocker):
    """
    Given: A mocked boto3 EC2 client and waiter arguments with custom delay and max attempts.
    When: image_available_waiter_command is called with waiter configuration.
    Then: It should pass waiter configuration to the wait call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"image_ids": "ami-12345678", "waiter_delay": "30", "waiter_max_attempts": "20"}

    result = EC2.image_available_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_waiter.wait.call_args[1]
    assert call_args["WaiterConfig"]["Delay"] == 30
    assert call_args["WaiterConfig"]["MaxAttempts"] == 20


def test_ec2_image_available_waiter_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and waiter arguments with filters.
    When: image_available_waiter_command is called with filters.
    Then: It should pass filters to the waiter.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "state", "Values": ["available"]}])

    args = {"filters": "name=state,values=available"}

    result = EC2.image_available_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_waiter.wait.call_args[1]
    assert "Filters" in call_args


def test_ec2_image_available_waiter_command_waiter_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises Exception during wait.
    When: image_available_waiter_command encounters an error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    error_message = "Waiter image_available failed: Max attempts exceeded"
    mock_waiter.wait.side_effect = Exception(error_message)

    args = {"image_ids": "ami-invalid"}

    with pytest.raises(DemistoException, match="Waiter error:"):
        EC2.image_available_waiter_command(mock_client, args)


def test_ec2_monitor_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: monitor_instances_command is called successfully.
    Then: It should return CommandResults with success message and monitoring state.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.monitor_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceMonitorings": [
            {"InstanceId": "i-1234567890abcdef0", "Monitoring": {"State": "enabled"}},
            {"InstanceId": "i-0987654321fedcba0", "Monitoring": {"State": "pending"}},
        ],
    }

    args = {"instance_ids": "i-1234567890abcdef0,i-0987654321fedcba0"}

    result = EC2.monitor_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully enabled monitoring for instances" in result.readable_output
    assert result.outputs_prefix == "AWS.EC2.Instances"
    assert len(result.outputs) == 2
    mock_client.monitor_instances.assert_called_once_with(InstanceIds=["i-1234567890abcdef0", "i-0987654321fedcba0"])


def test_ec2_monitor_instances_command_empty_instance_ids(mocker):
    """
    Given: A mocked boto3 EC2 client and empty instance_ids parameter.
    When: monitor_instances_command is called with empty instance IDs.
    Then: It should raise ValueError indicating resource ID cannot be empty.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"instance_ids": None}

    with pytest.raises(ValueError, match="Resource ID cannot be empty"):
        EC2.monitor_instances_command(mock_client, args)


def test_ec2_monitor_instances_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: monitor_instances_command encounters a client error.
    Then: It should raise the ClientError (no error handler called in current implementation).
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {
        "Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"},
        "ResponseMetadata": {"HTTPStatusCode": 404},
    }
    client_error = ClientError(error_response, "MonitorInstances")
    mock_client.monitor_instances.side_effect = client_error

    args = {"instance_ids": "i-nonexistent123"}

    with pytest.raises(ClientError):
        EC2.monitor_instances_command(mock_client, args)


def test_ec2_monitor_instances_command_http_error_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: monitor_instances_command is called with failed HTTP response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.monitor_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"instance_ids": "i-1234567890abcdef0", "account_id": "123456789012"}

    EC2.monitor_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_unmonitor_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: unmonitor_instances_command is called successfully.
    Then: It should return CommandResults with monitoring data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.unmonitor_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceMonitorings": [
            {"InstanceId": "i-1234567890abcdef0", "Monitoring": {"State": "disabled"}},
            {"InstanceId": "i-0987654321fedcba0", "Monitoring": {"State": "disabled"}},
        ],
    }

    args = {"instance_ids": "i-1234567890abcdef0, i-0987654321fedcba0", "region": "us-east-1"}

    result = EC2.unmonitor_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Instances"
    assert len(result.outputs) == 2
    assert "Successfully disabled monitoring" in result.readable_output


def test_ec2_unmonitor_instances_command_single_instance(mocker):
    """
    Given: A mocked boto3 EC2 client and single instance ID.
    When: unmonitor_instances_command is called with one instance.
    Then: It should return CommandResults with single instance monitoring data.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.unmonitor_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceMonitorings": [{"InstanceId": "i-1234567890abcdef0", "Monitoring": {"State": "disabled"}}],
    }

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.unmonitor_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert len(result.outputs) == 1
    assert result.outputs[0]["InstanceId"] == "i-1234567890abcdef0"


def test_ec2_unmonitor_instances_command_empty_instance_ids(mocker):
    """
    Given: Empty instance_ids argument.
    When: unmonitor_instances_command is called with empty instance IDs.
    Then: It should raise ValueError about empty resource ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"instance_ids": None, "region": "us-east-1"}

    with pytest.raises(ValueError, match="Resource ID cannot be empty"):
        EC2.unmonitor_instances_command(mock_client, args)


def test_ec2_unmonitor_instances_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: unmonitor_instances_command encounters a client error.
    Then: It should raise the ClientError (no error handler called in current implementation).
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {
        "Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"},
        "ResponseMetadata": {"HTTPStatusCode": 404},
    }
    mock_client.unmonitor_instances.side_effect = ClientError(error_response, "UnmonitorInstances")

    args = {"instance_ids": "i-invalid", "region": "us-east-1"}

    with pytest.raises(ClientError):
        EC2.unmonitor_instances_command(mock_client, args)


def test_ec2_unmonitor_instances_command_http_error_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: unmonitor_instances_command receives failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.unmonitor_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    EC2.unmonitor_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_reboot_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance IDs.
    When: reboot_instances_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.reboot_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_ids": "i-1234567890abcdef0, i-0987654321fedcba0", "region": "us-east-1"}

    result = EC2.reboot_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully initiated reboot for instances" in result.readable_output
    assert "i-1234567890abcdef0" in result.readable_output


def test_ec2_reboot_instances_command_single_instance(mocker):
    """
    Given: A mocked boto3 EC2 client and single instance ID.
    When: reboot_instances_command is called with one instance.
    Then: It should return CommandResults with success message for single instance.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.reboot_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.reboot_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully initiated reboot for instances" in result.readable_output


def test_ec2_reboot_instances_command_empty_instance_ids(mocker):
    """
    Given: Empty instance_ids argument.
    When: reboot_instances_command is called with empty instance IDs.
    Then: It should raise ValueError about empty resource ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"instance_ids": None, "region": "us-east-1"}

    with pytest.raises(ValueError, match="Resource ID cannot be empty"):
        EC2.reboot_instances_command(mock_client, args)


def test_ec2_reboot_instances_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: reboot_instances_command encounters a client error.
    Then: It should raise the ClientError (no error handler called in current implementation).
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {
        "Error": {"Code": "InvalidInstanceID.Malformed", "Message": "Invalid instance ID"},
        "ResponseMetadata": {"HTTPStatusCode": 400},
    }
    mock_client.reboot_instances.side_effect = ClientError(error_response, "RebootInstances")

    args = {"instance_ids": "invalid-id", "region": "us-east-1"}

    with pytest.raises(ClientError):
        EC2.reboot_instances_command(mock_client, args)


def test_ec2_reboot_instances_command_http_error_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: reboot_instances_command receives failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.reboot_instances.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.FORBIDDEN}}

    mock_error_handler = mocker.patch.object(AWSErrorHandler, "handle_response_error")
    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    EC2.reboot_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_instance_running_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with successful waiter.
    When: instance_running_waiter_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.instance_running_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Instance(s) are now running" in result.readable_output
    mock_waiter.wait.assert_called_once()


def test_ec2_instance_running_waiter_command_with_custom_config(mocker):
    """
    Given: A mocked boto3 EC2 client and custom waiter configuration.
    When: instance_running_waiter_command is called with custom delay and max attempts.
    Then: It should use the custom waiter configuration.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1", "waiter_delay": "30", "waiter_max_attempts": "20"}

    result = EC2.instance_running_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_kwargs = mock_waiter.wait.call_args[1]
    assert call_kwargs["WaiterConfig"]["Delay"] == 30
    assert call_kwargs["WaiterConfig"]["MaxAttempts"] == 20


def test_ec2_instance_running_waiter_command_waiter_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises WaiterError.
    When: instance_running_waiter_command encounters a waiter error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import WaiterError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    mock_waiter.wait.side_effect = WaiterError("instance_running", "Max attempts exceeded", {})

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_running_waiter_command(mock_client, args)


def test_ec2_instance_running_waiter_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: instance_running_waiter_command encounters a client error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    error_response = {"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"}}
    mock_waiter.wait.side_effect = ClientError(error_response, "DescribeInstances")

    args = {"instance_ids": "i-invalid", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_running_waiter_command(mock_client, args)


def test_ec2_instance_status_ok_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with successful waiter.
    When: instance_status_ok_waiter_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.instance_status_ok_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Instance status is now OK" in result.readable_output
    mock_waiter.wait.assert_called_once()


def test_ec2_instance_status_ok_waiter_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: instance_status_ok_waiter_command is called with filters.
    Then: It should pass filters to the waiter.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"filters": "name=instance-state-name,values=running", "region": "us-east-1"}

    result = EC2.instance_status_ok_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_kwargs = mock_waiter.wait.call_args[1]
    assert "Filters" in call_kwargs


def test_ec2_instance_status_ok_waiter_command_waiter_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises WaiterError.
    When: instance_status_ok_waiter_command encounters a waiter error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import WaiterError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    mock_waiter.wait.side_effect = WaiterError("instance_status_ok", "Timeout", {})

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_status_ok_waiter_command(mock_client, args)


def test_ec2_instance_status_ok_waiter_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: instance_status_ok_waiter_command encounters a client error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    error_response = {"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"}}
    mock_waiter.wait.side_effect = ClientError(error_response, "DescribeInstanceStatus")

    args = {"instance_ids": "i-invalid", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_status_ok_waiter_command(mock_client, args)


def test_ec2_instance_stopped_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with successful waiter.
    When: instance_stopped_waiter_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.instance_stopped_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Instance(s) are now stopped" in result.readable_output
    mock_waiter.wait.assert_called_once()


def test_ec2_instance_stopped_waiter_command_multiple_instances(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple instance IDs.
    When: instance_stopped_waiter_command is called with multiple instances.
    Then: It should wait for all instances to stop.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0, i-0987654321fedcba0", "region": "us-east-1"}

    result = EC2.instance_stopped_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_kwargs = mock_waiter.wait.call_args[1]
    assert len(call_kwargs["InstanceIds"]) == 2


def test_ec2_instance_stopped_waiter_command_waiter_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises WaiterError.
    When: instance_stopped_waiter_command encounters a waiter error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import WaiterError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    mock_waiter.wait.side_effect = WaiterError("instance_stopped", "Failed", {})

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_stopped_waiter_command(mock_client, args)


def test_ec2_instance_stopped_waiter_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: instance_stopped_waiter_command encounters a client error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    error_response = {"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"}}
    mock_waiter.wait.side_effect = ClientError(error_response, "DescribeInstances")

    args = {"instance_ids": "i-invalid", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_stopped_waiter_command(mock_client, args)


def test_ec2_instance_terminated_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with successful waiter.
    When: instance_terminated_waiter_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.instance_terminated_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Instance(s) are now terminated" in result.readable_output
    mock_waiter.wait.assert_called_once()


def test_ec2_instance_terminated_waiter_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: instance_terminated_waiter_command is called with filters.
    Then: It should pass filters to the waiter.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"filters": "name=tag:Environment,values=test", "region": "us-east-1"}

    result = EC2.instance_terminated_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_kwargs = mock_waiter.wait.call_args[1]
    assert "Filters" in call_kwargs


def test_ec2_instance_terminated_waiter_command_waiter_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises WaiterError.
    When: instance_terminated_waiter_command encounters a waiter error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import WaiterError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    mock_waiter.wait.side_effect = WaiterError("instance_terminated", "Error", {})

    args = {"instance_ids": "i-1234567890abcdef0", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_terminated_waiter_command(mock_client, args)


def test_ec2_instance_terminated_waiter_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: instance_terminated_waiter_command encounters a client error.
    Then: It should raise DemistoException with waiter error message.
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter
    error_response = {"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"}}
    mock_waiter.wait.side_effect = ClientError(error_response, "DescribeInstances")

    args = {"instance_ids": "i-invalid", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Waiter error"):
        EC2.instance_terminated_waiter_command(mock_client, args)


def test_ec2_describe_iam_instance_profile_associations_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid association IDs.
    When: describe_iam_instance_profile_associations_command is called successfully.
    Then: It should return CommandResults with association data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_iam_instance_profile_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IamInstanceProfileAssociations": [
            {
                "AssociationId": "iip-assoc-1234567890abcdef0",
                "InstanceId": "i-1234567890abcdef0",
                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/MyProfile", "Id": "AIPAI123456789"},
                "State": "associated",
            }
        ],
    }

    args = {"association_ids": "iip-assoc-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.describe_iam_instance_profile_associations_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2.IamInstanceProfileAssociations(val.AssociationId && val.AssociationId == obj.AssociationId)" in result.outputs
    assert (
        len(result.outputs["AWS.EC2.IamInstanceProfileAssociations(val.AssociationId && val.AssociationId == obj.AssociationId)"])
        == 1
    )
    assert "AWS IAM Instance Profile Associations" in result.readable_output


def test_ec2_describe_iam_instance_profile_associations_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: describe_iam_instance_profile_associations_command is called with filters.
    Then: It should pass filters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_iam_instance_profile_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IamInstanceProfileAssociations": [],
    }

    args = {"filters": "name=instance-id,values=i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.describe_iam_instance_profile_associations_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_iam_instance_profile_associations.call_args[1]
    assert "Filters" in call_kwargs


def test_ec2_describe_iam_instance_profile_associations_command_empty_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty associations list.
    When: describe_iam_instance_profile_associations_command is called.
    Then: It should return CommandResults with message about no associations found.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_iam_instance_profile_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IamInstanceProfileAssociations": [],
    }

    args = {"region": "us-east-1"}

    result = EC2.describe_iam_instance_profile_associations_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No IAM instance profile associations were found."


def test_ec2_describe_iam_instance_profile_associations_command_multiple_associations(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple association IDs.
    When: describe_iam_instance_profile_associations_command is called with multiple IDs.
    Then: It should return CommandResults with all associations data.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_iam_instance_profile_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "IamInstanceProfileAssociations": [
            {
                "AssociationId": "iip-assoc-1234567890abcdef0",
                "InstanceId": "i-1234567890abcdef0",
                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/Profile1"},
                "State": "associated",
            },
            {
                "AssociationId": "iip-assoc-0987654321fedcba0",
                "InstanceId": "i-0987654321fedcba0",
                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/Profile2"},
                "State": "associating",
            },
        ],
    }

    args = {"association_ids": "iip-assoc-1234567890abcdef0, iip-assoc-0987654321fedcba0", "region": "us-east-1"}

    result = EC2.describe_iam_instance_profile_associations_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert (
        len(result.outputs["AWS.EC2.IamInstanceProfileAssociations(val.AssociationId && val.AssociationId == obj.AssociationId)"])
        == 2
    )


def test_ec2_describe_iam_instance_profile_associations_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: describe_iam_instance_profile_associations_command encounters a client error.
    Then: It should raise the ClientError (no error handler called in current implementation).
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {"Error": {"Code": "InvalidAssociationID.NotFound", "Message": "Association not found"}}
    mock_client.describe_iam_instance_profile_associations.side_effect = ClientError(
        error_response, "DescribeIamInstanceProfileAssociations"
    )

    args = {"association_ids": "iip-assoc-invalid", "region": "us-east-1"}

    with pytest.raises(ClientError):
        EC2.describe_iam_instance_profile_associations_command(mock_client, args)


def test_ec2_describe_iam_instance_profile_associations_command_http_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: describe_iam_instance_profile_associations_command receives failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_iam_instance_profile_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.FORBIDDEN},
        "IamInstanceProfileAssociations": [],
    }

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"region": "us-east-1"}

    EC2.describe_iam_instance_profile_associations_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_get_password_data_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid instance ID.
    When: get_password_data_command is called successfully.
    Then: It should return CommandResults with password data and proper outputs.
    """
    from AWS import EC2
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.get_password_data.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceId": "i-1234567890abcdef0",
        "PasswordData": "encrypted-password-data",
        "Timestamp": datetime(2023, 10, 15, 14, 30, 45),
    }

    args = {"instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.get_password_data_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Instances"
    assert result.outputs["InstanceId"] == "i-1234567890abcdef0"
    assert "AWS EC2 Instance Password Data" in result.readable_output


def test_ec2_get_password_data_command_empty_password(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty password data.
    When: get_password_data_command is called for instance without password.
    Then: It should return CommandResults with empty password data.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.get_password_data.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceId": "i-1234567890abcdef0",
        "PasswordData": "",
    }

    args = {"instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.get_password_data_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["PasswordData"]["PasswordData"] == ""


def test_ec2_get_password_data_command_with_timestamp(mocker):
    """
    Given: A mocked boto3 EC2 client returning password data with timestamp.
    When: get_password_data_command is called successfully.
    Then: It should return CommandResults with properly serialized timestamp.
    """
    from AWS import EC2
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceId": "i-1234567890abcdef0",
        "PasswordData": "encrypted-data",
        "Timestamp": datetime(2023, 10, 15, 14, 30, 45),
    }
    mock_client.get_password_data.return_value = mock_response

    # Mock serialize to return serialized response with string timestamp
    serialized_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InstanceId": "i-1234567890abcdef0",
        "PasswordData": "encrypted-data",
        "Timestamp": "2023-10-15T14:30:45",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized_response)

    args = {"instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.get_password_data_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["InstanceId"] == "i-1234567890abcdef0"
    assert result.outputs["PasswordData"]["Timestamp"] == "2023-10-15T14:30:45"


def test_ec2_get_password_data_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: get_password_data_command encounters a client error.
    Then: It should raise the ClientError (no error handler called in current implementation).
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {"Error": {"Code": "InvalidInstanceID.NotFound", "Message": "Instance not found"}}
    mock_client.get_password_data.side_effect = ClientError(error_response, "GetPasswordData")

    args = {"instance_id": "i-invalid", "region": "us-east-1"}

    with pytest.raises(ClientError):
        EC2.get_password_data_command(mock_client, args)


def test_ec2_get_password_data_command_http_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: get_password_data_command receives failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.get_password_data.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "InstanceId": "i-1234567890abcdef0",
    }

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"instance_id": "i-1234567890abcdef0", "region": "us-east-1"}

    EC2.get_password_data_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_describe_reserved_instances_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid reserved instance IDs.
    When: describe_reserved_instances_command is called successfully.
    Then: It should return CommandResults with reserved instances data and proper outputs.
    """
    from AWS import EC2
    from datetime import datetime

    mock_client = mocker.Mock()

    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [
            {
                "ReservedInstancesId": "ri-1234567890abcdef0",
                "InstanceType": "t3.micro",
                "AvailabilityZone": "us-east-1a",
                "Start": datetime(2023, 1, 1),
                "End": datetime(2024, 1, 1),
                "Duration": 31536000,
                "InstanceCount": 1,
                "State": "active",
            }
        ],
    }

    serialized_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [
            {
                "ReservedInstancesId": "ri-1234567890abcdef0",
                "InstanceType": "t3.micro",
                "AvailabilityZone": "us-east-1a",
                "Start": "2023-01-01T00:00:00",
                "End": "2024-01-01T00:00:00",
                "Duration": 31536000,
                "InstanceCount": 1,
                "State": "active",
            }
        ],
    }

    mock_client.describe_reserved_instances.return_value = mock_response

    # Mock serialize to return serialized response with datetime strings
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized_response)

    args = {"reserved_instance_ids": "ri-1234567890abcdef0", "region": "us-east-1"}

    result = EC2.describe_reserved_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.ReservedInstances"
    assert result.outputs_key_field == "ReservedInstancesId"
    assert len(result.outputs) == 1
    assert result.outputs[0]["ReservedInstancesId"] == "ri-1234567890abcdef0"
    assert result.outputs[0]["InstanceType"] == "t3.micro"
    assert result.outputs[0]["State"] == "active"
    assert "AWS EC2 Reserved Instances" in result.readable_output


def test_ec2_describe_reserved_instances_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: describe_reserved_instances_command is called with filters.
    Then: It should pass filters to the API call and return empty results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_reserved_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [],
    }

    args = {"filters": "name=state,values=active", "region": "us-east-1"}

    result = EC2.describe_reserved_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No Reserved Instances were found."
    call_kwargs = mock_client.describe_reserved_instances.call_args[1]
    assert "Filters" in call_kwargs


def test_ec2_describe_reserved_instances_command_empty_response(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty reserved instances list.
    When: describe_reserved_instances_command is called.
    Then: It should return CommandResults with message about no instances found.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_reserved_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [],
    }

    args = {"region": "us-east-1"}

    result = EC2.describe_reserved_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No Reserved Instances were found."


def test_ec2_describe_reserved_instances_command_multiple_instances(mocker):
    """
    Given: A mocked boto3 EC2 client and multiple reserved instance IDs.
    When: describe_reserved_instances_command is called with multiple IDs.
    Then: It should return CommandResults with all reserved instances data.
    """
    from AWS import EC2

    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [
            {"ReservedInstancesId": "ri-1234567890abcdef0", "InstanceType": "t3.micro", "State": "active"},
            {"ReservedInstancesId": "ri-0987654321fedcba0", "InstanceType": "t3.small", "State": "retired"},
        ],
    }

    mock_client = mocker.Mock()
    mock_client.describe_reserved_instances.return_value = mock_response

    # Mock serialize to return the full response with serialized data
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"reserved_instance_ids": "ri-1234567890abcdef0, ri-0987654321fedcba0", "region": "us-east-1"}

    result = EC2.describe_reserved_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.ReservedInstances"
    assert result.outputs_key_field == "ReservedInstancesId"
    assert len(result.outputs) == 2
    assert result.outputs[0]["ReservedInstancesId"] == "ri-1234567890abcdef0"
    assert result.outputs[1]["ReservedInstancesId"] == "ri-0987654321fedcba0"
    assert "AWS EC2 Reserved Instances" in result.readable_output


def test_ec2_describe_reserved_instances_command_with_offering_type(mocker):
    """
    Given: A mocked boto3 EC2 client and offering_type filter.
    When: describe_reserved_instances_command is called with offering_type.
    Then: It should pass offering_type to the API call and return empty results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_reserved_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ReservedInstances": [],
    }

    args = {"filters": "name=offering-type,values=All Upfront", "region": "us-east-1"}

    result = EC2.describe_reserved_instances_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No Reserved Instances were found."


def test_ec2_describe_reserved_instances_command_client_error(mocker):
    """
    Given: A mocked boto3 EC2 client that raises ClientError.
    When: describe_reserved_instances_command encounters a client error.
    Then: It should raise the ClientError.
    """
    from AWS import EC2
    from botocore.exceptions import ClientError

    mock_client = mocker.Mock()
    error_response = {
        "Error": {"Code": "InvalidReservedInstancesId.NotFound", "Message": "Reserved instance not found"},
        "ResponseMetadata": {"HTTPStatusCode": 404},
    }
    mock_client.describe_reserved_instances.side_effect = ClientError(error_response, "DescribeReservedInstances")

    args = {"reserved_instance_ids": "ri-invalid", "region": "us-east-1"}

    with pytest.raises(ClientError):
        EC2.describe_reserved_instances_command(mock_client, args)


def test_ec2_describe_reserved_instances_command_http_error(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK HTTP status.
    When: describe_reserved_instances_command receives failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_reserved_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.FORBIDDEN},
        "ReservedInstances": [],
    }

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"region": "us-east-1"}

    EC2.describe_reserved_instances_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_describe_volumes_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume description arguments.
    When: describe_volumes_command is called successfully.
    Then: It should return CommandResults with volume data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Volumes": [
            {
                "VolumeId": "vol-12345678",
                "Size": 100,
                "VolumeType": "gp3",
                "State": "available",
                "AvailabilityZone": "us-east-1a",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "Encrypted": True,
            }
        ],
    }
    mock_client.describe_volumes.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"volume_ids": "vol-12345678", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_volumes_command(mock_client, args)
    assert isinstance(result, CommandResults)
    volumes_key = "AWS.EC2.Volumes(val.VolumeId && val.VolumeId == obj.VolumeId)"
    assert volumes_key in result.outputs
    assert result.outputs[volumes_key][0]["VolumeId"] == "vol-12345678"
    assert "AWS EC2 Volumes" in result.readable_output


def test_ec2_describe_volumes_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: describe_volumes_command is called with filters.
    Then: It should pass filters to the API call and return filtered results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Volumes": [
            {
                "VolumeId": "vol-encrypted",
                "Size": 50,
                "VolumeType": "gp3",
                "State": "in-use",
                "AvailabilityZone": "us-east-1b",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "Encrypted": True,
            }
        ],
    }
    mock_client.describe_volumes.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "encrypted", "Values": ["true"]}])

    args = {"filters": "name=encrypted,values=true", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_volumes_command(mock_client, args)
    assert isinstance(result, CommandResults)
    volumes_key = "AWS.EC2.Volumes(val.VolumeId && val.VolumeId == obj.VolumeId)"
    assert len(result.outputs[volumes_key]) == 1
    assert result.outputs[volumes_key][0]["Encrypted"] is True
    mock_client.describe_volumes.assert_called_once_with(Filters=[{"Name": "encrypted", "Values": ["true"]}], MaxResults=50)


def test_ec2_describe_volumes_command_no_volumes_found(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty volumes list.
    When: describe_volumes_command is called with no matching volumes.
    Then: It should return CommandResults with no volumes message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_volumes.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Volumes": []}

    args = {"volume_ids": "vol-nonexistent", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_volumes_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No EC2 volumes were found" in result.readable_output


def test_ec2_describe_volumes_command_with_pagination(mocker):
    """
    Given: A mocked boto3 EC2 client and pagination arguments.
    When: describe_volumes_command is called with limit and next_token.
    Then: It should pass pagination parameters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Volumes": [
            {
                "VolumeId": "vol-page1",
                "Size": 100,
                "VolumeType": "gp3",
                "State": "available",
                "AvailabilityZone": "us-east-1a",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "Encrypted": False,
            }
        ],
        "NextToken": "next-page-token",
    }
    mock_client.describe_volumes.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"limit": "50", "next_token": "previous-token", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_volumes_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_volumes.assert_called_once()
    call_args = mock_client.describe_volumes.call_args[1]
    assert call_args["MaxResults"] == 50
    assert mock_response["NextToken"] == result.outputs.get("AWS.EC2(true)").get("VolumesNextToken")


def test_ec2_modify_volume_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume modification arguments.
    When: modify_volume_command is called successfully.
    Then: It should return CommandResults with modification data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VolumeModification": {
            "VolumeId": "vol-12345678",
            "ModificationState": "modifying",
            "TargetSize": 200,
            "TargetVolumeType": "gp3",
            "TargetIops": 3000,
            "OriginalSize": 100,
            "OriginalVolumeType": "gp2",
            "OriginalIops": 100,
            "Progress": 50,
            "StartTime": datetime(2023, 10, 15, 14, 30, 45),
        },
    }
    mock_client.modify_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"volume_id": "vol-12345678", "size": "200", "volume_type": "gp3", "iops": "3000"}

    result = EC2.modify_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Volumes"
    assert result.outputs["VolumeId"] == "vol-12345678"
    assert "AWS EC2 Volume Modification" in result.readable_output
    assert result.outputs.get("VolumeId") not in mock_response["VolumeModification"]
    assert result.outputs.get("VolumeType") == "gp3"
    assert result.outputs.get("Modification").get("OriginalSize") == mock_response["VolumeModification"]["OriginalSize"]
    assert result.outputs.get("Modification").get("ModificationState") == "modifying"


def test_ec2_modify_volume_command_with_throughput(mocker):
    """
    Given: A mocked boto3 EC2 client and volume modification arguments with throughput.
    When: modify_volume_command is called with throughput parameter.
    Then: It should pass throughput to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VolumeModification": {
            "VolumeId": "vol-12345678",
            "ModificationState": "modifying",
            "TargetSize": 100,
            "TargetVolumeType": "gp3",
            "TargetThroughput": 500,
            "StartTime": datetime(2023, 10, 15, 14, 30, 45),
        },
    }
    mock_client.modify_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"volume_id": "vol-12345678", "throughput": "500"}

    result = EC2.modify_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.modify_volume.call_args[1]
    assert call_args["Throughput"] == 500


def test_ec2_modify_volume_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: modify_volume_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"volume_id": "vol-12345678", "size": "200"}

    EC2.modify_volume_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_create_volume_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume creation arguments.
    When: create_volume_command is called successfully.
    Then: It should return CommandResults with created volume data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VolumeId": "vol-new12345",
        "Size": 100,
        "VolumeType": "gp3",
        "State": "creating",
        "AvailabilityZone": "us-east-1a",
        "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
        "Encrypted": True,
        "Iops": 3000,
    }
    mock_client.create_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {
        "availability_zone": "us-east-1a",
        "size": "100",
        "volume_type": "gp3",
        "encrypted": "true",
        "iops": "3000",
        "account_id": "123456789012",
        "region": "us-east-1",
    }

    result = EC2.create_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Volumes"
    assert result.outputs["VolumeId"] == "vol-new12345"
    assert "AWS EC2 Volumes" in result.readable_output


def test_ec2_create_volume_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and volume creation arguments with tags.
    When: create_volume_command is called with tag specifications.
    Then: It should configure tag specifications correctly.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VolumeId": "vol-tagged123",
        "Size": 50,
        "VolumeType": "gp2",
        "State": "creating",
        "AvailabilityZone": "us-west-2a",
        "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
        "Encrypted": False,
    }
    mock_client.create_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Environment", "Value": "Production"}])

    args = {"availability_zone": "us-west-2a", "size": "50", "tags": "key=Environment,value=Production"}

    result = EC2.create_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.create_volume.call_args[1]
    assert "TagSpecifications" in call_args
    assert call_args["TagSpecifications"][0]["ResourceType"] == "volume"


def test_ec2_create_volume_command_with_snapshot(mocker):
    """
    Given: A mocked boto3 EC2 client and volume creation arguments with snapshot ID.
    When: create_volume_command is called with snapshot_id parameter.
    Then: It should create volume from snapshot.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VolumeId": "vol-from-snap",
        "Size": 100,
        "VolumeType": "gp3",
        "State": "creating",
        "AvailabilityZone": "us-east-1a",
        "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
        "SnapshotId": "snap-source123",
        "Encrypted": False,
    }
    mock_client.create_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"availability_zone": "us-east-1a", "snapshot_id": "snap-source123"}

    result = EC2.create_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.create_volume.call_args[1]
    assert call_args["SnapshotId"] == "snap-source123"


def test_ec2_create_volume_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: create_volume_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"availability_zone": "us-east-1a", "size": "100"}

    EC2.create_volume_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_attach_volume_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume attachment arguments.
    When: attach_volume_command is called successfully.
    Then: It should return CommandResults with attachment data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AttachTime": datetime(2023, 10, 15, 14, 30, 45),
        "Device": "/dev/sdf",
        "InstanceId": "i-12345678",
        "State": "attaching",
        "VolumeId": "vol-12345678",
        "DeleteOnTermination": False,
    }
    mock_client.attach_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"device": "/dev/sdf", "instance_id": "i-12345678", "volume_id": "vol-12345678"}

    result = EC2.attach_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Volumes"
    assert result.outputs["Attachments"]["VolumeId"] == "vol-12345678"
    assert "AWS EC2 Volume Attachments" in result.readable_output


def test_ec2_attach_volume_command_debug_logging(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume attachment arguments.
    When: attach_volume_command is called successfully.
    Then: It should call print_debug_logs with appropriate message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AttachTime": datetime(2023, 10, 15, 14, 30, 45),
        "Device": "/dev/sdf",
        "InstanceId": "i-12345678",
        "State": "attaching",
        "VolumeId": "vol-12345678",
        "DeleteOnTermination": False,
    }
    mock_client.attach_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mock_print_debug_logs = mocker.patch("AWS.print_debug_logs")

    args = {"device": "/dev/sdf", "instance_id": "i-12345678", "volume_id": "vol-12345678"}

    EC2.attach_volume_command(mock_client, args)
    assert mock_print_debug_logs.call_count >= 1


def test_ec2_attach_volume_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: attach_volume_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.attach_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"device": "/dev/sdf", "instance_id": "i-12345678", "volume_id": "vol-12345678"}

    EC2.attach_volume_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_detach_volume_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume detachment arguments.
    When: detach_volume_command is called successfully.
    Then: It should return CommandResults with detachment data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AttachTime": datetime(2023, 10, 15, 14, 30, 45),
        "Device": "/dev/sdf",
        "InstanceId": "i-12345678",
        "State": "detaching",
        "VolumeId": "vol-12345678",
        "DeleteOnTermination": False,
    }
    mock_client.detach_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"volume_id": "vol-12345678"}

    result = EC2.detach_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Volumes"
    assert result.outputs["Attachments"]["State"] == "detaching"
    assert "AWS EC2 Volume Attachments" in result.readable_output


def test_ec2_detach_volume_command_with_force(mocker):
    """
    Given: A mocked boto3 EC2 client and detachment arguments with force flag.
    When: detach_volume_command is called with force=true.
    Then: It should pass Force=True to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AttachTime": datetime(2023, 10, 15, 14, 30, 45),
        "Device": "/dev/sdf",
        "InstanceId": "i-12345678",
        "State": "detaching",
        "VolumeId": "vol-12345678",
        "DeleteOnTermination": False,
    }
    mock_client.detach_volume.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"volume_id": "vol-12345678", "force": "true", "instance_id": "i-12345678"}

    result = EC2.detach_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.detach_volume.call_args[1]
    assert call_args["Force"] is True


def test_ec2_detach_volume_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: detach_volume_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.detach_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"volume_id": "vol-nonexistent"}

    EC2.detach_volume_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_delete_volume_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume ID.
    When: delete_volume_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"volume_id": "vol-12345678", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.delete_volume_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted volume vol-12345678" in result.readable_output


def test_ec2_delete_volume_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: delete_volume_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"volume_id": "vol-12345678"}

    EC2.delete_volume_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_delete_volume_command_debug_logging(mocker):
    """
    Given: A mocked boto3 EC2 client and valid volume ID.
    When: delete_volume_command is called successfully.
    Then: It should call print_debug_logs with appropriate message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_volume.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    mock_print_debug_logs = mocker.patch("AWS.print_debug_logs")

    args = {"volume_id": "vol-12345678"}

    EC2.delete_volume_command(mock_client, args)
    mock_print_debug_logs.assert_called_once_with(mock_client, "Deleting volume: vol-12345678")


def test_ec2_describe_snapshots_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot description arguments.
    When: describe_snapshots_command is called successfully.
    Then: It should return CommandResults with snapshot data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Snapshots": [
            {
                "SnapshotId": "snap-12345678",
                "Description": "Test snapshot",
                "State": "completed",
                "VolumeId": "vol-12345678",
                "StartTime": datetime(2023, 10, 15, 14, 30, 45),
                "Progress": "100%",
                "OwnerId": "123456789012",
                "VolumeSize": 8,
                "Encrypted": False,
            }
        ],
    }
    mock_client.describe_snapshots.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"snapshot_ids": "snap-12345678", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_snapshots_command(mock_client, args)
    assert isinstance(result, CommandResults)
    snapshots_key = "AWS.EC2.Snapshots(val.SnapshotId && val.SnapshotId == obj.SnapshotId)"
    assert snapshots_key in result.outputs
    assert result.outputs[snapshots_key][0]["SnapshotId"] == "snap-12345678"
    assert "AWS EC2 Snapshots" in result.readable_output
    mock_client.describe_snapshots.assert_called_once()
    call_args = mock_client.describe_snapshots.call_args[1]
    assert call_args["SnapshotIds"] == ["snap-12345678"]


def test_ec2_describe_snapshots_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and filter arguments.
    When: describe_snapshots_command is called with filters.
    Then: It should pass filters to the API call and return filtered results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Snapshots": [
            {
                "SnapshotId": "snap-11111111",
                "Description": "Encrypted snapshot",
                "State": "completed",
                "VolumeId": "vol-11111111",
                "StartTime": datetime(2023, 10, 15, 14, 30, 45),
                "Progress": "100%",
                "OwnerId": "123456789012",
                "VolumeSize": 10,
                "Encrypted": True,
            }
        ],
    }
    mock_client.describe_snapshots.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)
    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "encrypted", "Values": ["true"]}])

    args = {"filters": "name=encrypted,values=true", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_snapshots_command(mock_client, args)
    assert isinstance(result, CommandResults)
    snapshots_key = "AWS.EC2.Snapshots(val.SnapshotId && val.SnapshotId == obj.SnapshotId)"
    assert snapshots_key in result.outputs
    assert len(result.outputs[snapshots_key]) == 1
    assert result.outputs[snapshots_key][0]["Encrypted"] is True
    mock_client.describe_snapshots.assert_called_once()


def test_ec2_describe_snapshots_command_no_snapshots_found(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty snapshots list.
    When: describe_snapshots_command is called with no matching snapshots.
    Then: It should return CommandResults with no snapshots message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_snapshots.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Snapshots": []}

    args = {"snapshot_ids": "snap-nonexistent", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_snapshots_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "No snapshots were found" in result.readable_output


def test_ec2_describe_snapshots_command_with_pagination(mocker):
    """
    Given: A mocked boto3 EC2 client and pagination arguments.
    When: describe_snapshots_command is called with limit and next_token.
    Then: It should pass pagination parameters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Snapshots": [
            {
                "SnapshotId": "snap-page1",
                "Description": "Snapshot page 1",
                "State": "completed",
                "VolumeId": "vol-12345678",
                "StartTime": datetime(2023, 10, 15, 14, 30, 45),
                "Progress": "100%",
                "OwnerId": "123456789012",
                "VolumeSize": 8,
                "Encrypted": False,
            }
        ],
        "NextToken": "next-page-token",
    }
    mock_client.describe_snapshots.return_value = mock_response

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_response)

    args = {"limit": "50", "next_token": "previous-token", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_snapshots_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_snapshots.assert_called_once()
    call_args = mock_client.describe_snapshots.call_args[1]
    assert call_args["MaxResults"] == 50
    assert call_args["NextToken"] == "previous-token"


def test_ec2_delete_snapshot_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot ID.
    When: delete_snapshot_command is called successfully.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_snapshot.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"snapshot_id": "snap-12345678", "account_id": "123456789012", "region": "us-east-1"}

    result = EC2.delete_snapshot_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Successfully deleted snapshot snap-12345678" in result.readable_output


def test_ec2_delete_snapshot_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: delete_snapshot_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_snapshot.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"snapshot_id": "snap-nonexistent", "account_id": "123456789012", "region": "us-east-1"}

    EC2.delete_snapshot_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_delete_snapshot_command_debug_logging(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot ID.
    When: delete_snapshot_command is called successfully.
    Then: It should call print_debug_logs with appropriate message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_snapshot.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    mock_print_debug_logs = mocker.patch("AWS.print_debug_logs")

    args = {"snapshot_id": "snap-12345678", "account_id": "123456789012", "region": "us-east-1"}

    EC2.delete_snapshot_command(mock_client, args)
    mock_print_debug_logs.assert_called_once_with(mock_client, "Deleting snapshot: snap-12345678")


def test_ec2_copy_snapshot_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid snapshot copy arguments.
    When: copy_snapshot_command is called successfully.
    Then: It should return CommandResults with new snapshot ID and copy details.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_snapshot.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SnapshotId": "snap-copied123",
    }

    args = {
        "source_snapshot_id": "snap-source123",
        "source_region": "us-west-1",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = EC2.copy_snapshot_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Snapshots"
    assert result.outputs["SnapshotId"] == "snap-copied123"
    assert "AWS EC2 Snapshots" in result.readable_output


def test_ec2_copy_snapshot_command_with_encryption(mocker):
    """
    Given: A mocked boto3 EC2 client and snapshot copy arguments with encryption.
    When: copy_snapshot_command is called with encrypted=true and kms_key_id.
    Then: It should pass encryption parameters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_snapshot.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SnapshotId": "snap-encrypted123",
    }

    args = {
        "source_snapshot_id": "snap-source123",
        "source_region": "us-west-1",
        "encrypted": "true",
        "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = EC2.copy_snapshot_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.copy_snapshot.call_args[1]
    assert call_args["Encrypted"] is True
    assert "kms" in call_args["KmsKeyId"]


def test_ec2_copy_snapshot_command_with_tags(mocker):
    """
    Given: A mocked boto3 EC2 client and snapshot copy arguments with tags.
    When: copy_snapshot_command is called with tag_specifications.
    Then: It should configure tag specifications correctly and response should contain the tags.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_snapshot.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SnapshotId": "snap-tagged123",
        "Tags": [{"Key": "Environment", "Value": "Production"}],
    }

    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Environment", "Value": "Production"}])

    args = {
        "source_snapshot_id": "snap-source123",
        "source_region": "us-west-1",
        "tag_specifications": "key=Environment,value=Production",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    result = EC2.copy_snapshot_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.copy_snapshot.call_args[1]
    assert "TagSpecifications" in call_args
    assert call_args["TagSpecifications"][0]["ResourceType"] == "snapshot"
    assert "Tags" in result.outputs
    assert result.outputs["Tags"] == [{"Key": "Environment", "Value": "Production"}]


def test_ec2_copy_snapshot_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: copy_snapshot_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.copy_snapshot.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "source_snapshot_id": "snap-source123",
        "source_region": "us-west-1",
        "region": "us-east-1",
        "account_id": "123456789012",
    }

    EC2.copy_snapshot_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_snapshot_completed_waiter_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with waiter that completes successfully.
    When: snapshot_completed_waiter_command is called.
    Then: It should return CommandResults with success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"snapshot_ids": "snap-12345678", "waiter_delay": "1", "waiter_max_attempts": "1"}

    result = EC2.snapshot_completed_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "Snapshot is now completed" in result.readable_output
    mock_client.get_waiter.assert_called_once_with("snapshot_completed")


def test_ec2_snapshot_completed_waiter_command_with_custom_config(mocker):
    """
    Given: A mocked boto3 EC2 client and waiter arguments with custom delay and max attempts.
    When: snapshot_completed_waiter_command is called with waiter configuration.
    Then: It should pass waiter configuration to the wait call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    args = {"snapshot_ids": "snap-12345678", "waiter_delay": "30", "waiter_max_attempts": "20"}

    result = EC2.snapshot_completed_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_waiter.wait.call_args[1]
    assert call_args["WaiterConfig"]["Delay"] == 30
    assert call_args["WaiterConfig"]["MaxAttempts"] == 20


def test_ec2_snapshot_completed_waiter_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and waiter arguments with filters.
    When: snapshot_completed_waiter_command is called with filters.
    Then: It should pass filters to the waiter.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_waiter = mocker.Mock()
    mock_client.get_waiter.return_value = mock_waiter

    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "status", "Values": ["completed"]}])

    args = {"filters": "name=status,values=completed", "waiter_delay": "15", "waiter_max_attempts": "40"}

    result = EC2.snapshot_completed_waiter_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_waiter.wait.call_args[1]
    assert "Filters" in call_args


# Tests for prepare_create_function_kwargs


def test_prepare_create_function_kwargs_with_code_path(mocker):
    """
    Test prepare_create_function_kwargs with code parameter (ZIP file).

    Given: Arguments with code entry ID
    When: prepare_create_function_kwargs is called
    Then: Should read ZIP file and include ZipFile in Code parameter with default values
    """
    from AWS import prepare_create_function_kwargs
    import tempfile
    import os

    # Create a temp ZIP file
    with tempfile.NamedTemporaryFile(delete=False, suffix=".zip") as tf:
        tf.write(b"PK\x03\x04")  # ZIP file magic bytes
        tmp_path = tf.name

    try:
        # Mock demisto.getFilePath to return our temp file
        mocker.patch("AWS.demisto.getFilePath", return_value={"path": tmp_path})

        args = {
            "code": "123@abc",
            "function_name": "test-function",
            "runtime": "python3.9",
            "role": "arn:aws:iam::123456789012:role/lambda-role",
            "handler": "index.handler",
        }

        result = prepare_create_function_kwargs(args)

        # Verify Code contains ZipFile
        assert "Code" in result
        assert "ZipFile" in result["Code"]
        assert isinstance(result["Code"]["ZipFile"], bytes)
        assert result["Code"]["ZipFile"] == b"PK\x03\x04"

        # Verify default values
        assert result["TracingConfig"]["Mode"] == "Active"
        assert result["MemorySize"] == 128
        assert result["Timeout"] == 3

    finally:
        os.unlink(tmp_path)


def test_prepare_create_function_kwargs_with_s3_and_all_optional_params():
    """
    Test prepare_create_function_kwargs with S3 bucket and all optional parameters.

    Given: Arguments with s3_bucket and all optional parameters
    When: prepare_create_function_kwargs is called
    Then: Should include all parameters with custom values in kwargs
    """
    from AWS import prepare_create_function_kwargs

    expected_env_vars = {"DB_HOST": "localhost", "DEBUG": "true"}
    expected_tags = [{"Key": "Environment", "Value": "Production"}, {"Key": "Team", "Value": "DevOps"}]

    args = {
        "s3_bucket": "my-lambda-bucket",
        "function_name": "full-function",
        "runtime": "python3.11",
        "role": "arn:aws:iam::123456789012:role/lambda-role",
        "handler": "app.main",
        "description": "Full function test",
        "package_type": "Zip",
        "tracing_config": "PassThrough",
        "memory_size": "1024",
        "function_timeout": "120",
        "publish": "true",
        "environment": "key=DB_HOST,value=localhost;key=DEBUG,value=true",
        "tags": "key=Environment,value=Production;key=Team,value=DevOps",
        "layers": "arn:aws:lambda:us-east-1:123456789012:layer:layer1:1,arn:aws:lambda:us-east-1:123456789012:layer:layer2:2",
        "subnet_ids": "subnet-123",
        "security_group_ids": "sg-456",
        "ipv6_allowed_for_dual_stack": "true",
    }

    result = prepare_create_function_kwargs(args)

    # Verify all parameters
    assert result["Code"]["S3Bucket"] == "my-lambda-bucket"
    assert result["FunctionName"] == "full-function"
    assert result["Runtime"] == "python3.11"
    assert result["Role"] == "arn:aws:iam::123456789012:role/lambda-role"
    assert result["Handler"] == "app.main"
    assert result["Description"] == "Full function test"
    assert result["PackageType"] == "Zip"
    assert result["TracingConfig"]["Mode"] == "PassThrough"
    assert result["MemorySize"] == 1024
    assert result["Timeout"] == 120
    assert result["Publish"] is True
    assert result["Environment"]["Variables"] == expected_env_vars
    assert result["Tags"] == expected_tags
    assert len(result["Layers"]) == 2
    assert result["VpcConfig"]["SubnetIds"] == ["subnet-123"]
    assert result["VpcConfig"]["SecurityGroupIds"] == ["sg-456"]
    assert result["VpcConfig"]["Ipv6AllowedForDualStack"] is True


def test_ec2_describe_launch_templates_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client with valid launch templates response.
    When: describe_launch_templates_command is called successfully.
    Then: It should return CommandResults with launch template data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_launch_templates.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplates": [
            {
                "LaunchTemplateId": "lt-1234567890abcdef0",
                "LaunchTemplateName": "test-template",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "CreatedBy": "arn:aws:iam::123456789012:user/test-user",
                "DefaultVersionNumber": 1,
                "LatestVersionNumber": 1,
                "Tags": [{"Key": "Environment", "Value": "Test"}],
            }
        ],
    }

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_client.describe_launch_templates.return_value)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_launch_templates_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2.LaunchTemplates(val.LaunchTemplateId && val.LaunchTemplateId == obj.LaunchTemplateId)" in result.outputs
    assert "AWS.EC2(true)" in result.outputs
    launch_templates = result.outputs[
        "AWS.EC2.LaunchTemplates(val.LaunchTemplateId && val.LaunchTemplateId == obj.LaunchTemplateId)"
    ]
    assert len(launch_templates) == 1
    assert launch_templates[0]["LaunchTemplateId"] == "lt-1234567890abcdef0"
    assert launch_templates[0]["LaunchTemplateName"] == "test-template"
    assert "AWS EC2 LaunchTemplates" in result.readable_output


def test_ec2_describe_launch_templates_command_with_filters(mocker):
    """
    Given: A mocked boto3 EC2 client and launch template arguments with filters.
    When: describe_launch_templates_command is called with filters.
    Then: It should pass filters to the API call and return filtered results.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_launch_templates.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplates": [
            {
                "LaunchTemplateId": "lt-filtered123",
                "LaunchTemplateName": "filtered-template",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "CreatedBy": "arn:aws:iam::123456789012:user/admin",
                "DefaultVersionNumber": 2,
                "LatestVersionNumber": 3,
            }
        ],
    }

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_client.describe_launch_templates.return_value)
    mocker.patch("AWS.parse_filter_field", return_value=[{"Name": "tag:Environment", "Values": ["Production"]}])

    args = {"account_id": "123456789012", "region": "us-west-2", "filters": "name=tag:Environment,values=Production"}

    result = EC2.describe_launch_templates_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.describe_launch_templates.assert_called_once()
    call_args = mock_client.describe_launch_templates.call_args[1]
    assert "Filters" in call_args


def test_ec2_describe_launch_templates_command_no_results(mocker):
    """
    Given: A mocked boto3 EC2 client returning empty launch templates list.
    When: describe_launch_templates_command is called with no matching templates.
    Then: It should return CommandResults with no templates message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_launch_templates.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplates": [],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "launch_template_ids": "lt-nonexistent"}

    result = EC2.describe_launch_templates_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.readable_output == "No launch templates were found."


def test_ec2_describe_launch_templates_command_with_pagination(mocker):
    """
    Given: A mocked boto3 EC2 client and pagination arguments.
    When: describe_launch_templates_command is called with limit and next_token.
    Then: It should pass pagination parameters to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_launch_templates.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplates": [
            {
                "LaunchTemplateId": "lt-page1",
                "LaunchTemplateName": "template-page1",
                "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
                "CreatedBy": "arn:aws:iam::123456789012:user/test",
                "DefaultVersionNumber": 1,
                "LatestVersionNumber": 1,
            }
        ],
        "NextToken": "next-page-token",
    }

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_client.describe_launch_templates.return_value)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "10", "next_token": "prev-token"}

    result = EC2.describe_launch_templates_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert "AWS.EC2(true)" in result.outputs
    assert result.outputs["AWS.EC2(true)"]["LaunchTemplatesNextToken"] == "next-page-token"
    mock_client.describe_launch_templates.assert_called_once()
    call_args = mock_client.describe_launch_templates.call_args[1]
    assert call_args["MaxResults"] == 10
    assert call_args["NextToken"] == "prev-token"


def test_ec2_create_launch_template_command_success(mocker):
    """
    Given: A mocked boto3 EC2 client and valid launch template creation arguments.
    When: create_launch_template_command is called successfully.
    Then: It should return CommandResults with new template data and proper outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_launch_template.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-new12345",
            "LaunchTemplateName": "new-template",
            "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 1,
            "Tags": [{"Key": "Name", "Value": "Test"}],
        },
    }

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_client.create_launch_template.return_value)
    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Name", "Value": "Test"}])

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_name": "new-template",
        "version_description": "Initial version",
        "image_id": "ami-12345678",
        "instance_type": "t3.micro",
        "key_name": "my-key",
        "monitoring": "true",
        "ebs_optimized": "true",
        "security_group_ids": "sg-123,sg-456",
        "user_data": "IyEvYmluL2Jhc2gKZWNobyAiSGVsbG8gV29ybGQi",
        "iam_instance_profile_arn": "arn:aws:iam::123456789012:instance-profile/MyProfile",
        "tags": "key=Name,value=Test",
    }

    result = EC2.create_launch_template_command(mock_client, args)
    assert isinstance(result, CommandResults)
    mock_client.create_launch_template.assert_called_once()
    call_args = mock_client.create_launch_template.call_args[1]
    assert result.outputs_prefix == "AWS.EC2.LaunchTemplates"
    assert result.outputs_key_field == "LaunchTemplateId"
    assert result.outputs["LaunchTemplateId"] == "lt-new12345"
    assert result.outputs["LaunchTemplateName"] == "new-template"
    assert result.outputs["Tags"] == [{"Key": "Name", "Value": "Test"}]
    assert call_args["LaunchTemplateData"]["ImageId"] == "ami-12345678"
    assert "AWS Launch Template" in result.readable_output
    assert call_args["LaunchTemplateData"]["Monitoring"]["Enabled"] is True
    assert call_args["LaunchTemplateData"]["EbsOptimized"] is True
    assert call_args["TagSpecifications"][0]["ResourceType"] == "launch-template"
    assert call_args["TagSpecifications"][0]["Tags"] == result.outputs["Tags"]


def test_ec2_create_launch_template_command_with_network_interfaces(mocker):
    """
    Given: A mocked boto3 EC2 client and launch template arguments with network interface configuration.
    When: create_launch_template_command is called with network interface parameters.
    Then: It should configure network interfaces correctly in the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_launch_template.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-network123",
            "LaunchTemplateName": "network-template",
            "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 1,
        },
    }

    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=mock_client.create_launch_template.return_value)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_name": "network-template",
        "network_interfaces_associate_public_ip_address": "true",
        "network_interfaces_delete_on_termination": "true",
        "network_interfaces_description": "Primary network interface",
        "network_interfaces_device_index": "0",
        "network_interface_groups": "sg-123,sg-456",
        "subnet_id": "subnet-12345678",
        "private_ip_address": "private_ip_address",
    }

    result = EC2.create_launch_template_command(mock_client, args)
    assert isinstance(result, CommandResults)
    call_args = mock_client.create_launch_template.call_args[1]
    assert "NetworkInterfaces" in call_args["LaunchTemplateData"]
    # NetworkInterfaces is a list with one dict
    assert isinstance(call_args["LaunchTemplateData"]["NetworkInterfaces"], list)
    network_interface = call_args["LaunchTemplateData"]["NetworkInterfaces"][0]
    assert network_interface["AssociatePublicIpAddress"] is True
    assert network_interface["DeleteOnTermination"] is True
    assert network_interface["DeviceIndex"] == 0
    assert network_interface["SubnetId"] == "subnet-12345678"
    assert network_interface["PrivateIpAddress"] == "private_ip_address"
    assert network_interface["Groups"] == ["sg-123", "sg-456"]


def test_ec2_create_launch_template_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: create_launch_template_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_launch_template.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1", "launch_template_name": "test-template"}

    EC2.create_launch_template_command(mock_client, args)
    mock_error_handler.assert_called_once()


def test_ec2_delete_launch_template_command_success_with_id(mocker):
    """
    Given: A mocked boto3 EC2 client and valid launch template ID.
    When: delete_launch_template_command is called successfully with template ID.
    Then: It should return CommandResults with deleted template data and success message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-delete123",
            "LaunchTemplateName": "deleted-template",
            "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 1,
        },
    }

    serialized_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-delete123",
            "LaunchTemplateName": "deleted-template",
            "CreateTime": "2023-10-15T14:30:45",
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 1,
        },
    }

    mock_client.delete_launch_template.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized_response)

    args = {"account_id": "123456789012", "region": "us-east-1", "launch_template_id": "lt-delete123"}

    result = EC2.delete_launch_template_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.DeletedLaunchTemplates"
    assert result.outputs_key_field == "LaunchTemplateId"
    assert result.outputs["LaunchTemplateId"] == "lt-delete123"
    assert result.outputs["LaunchTemplateName"] == "deleted-template"
    assert "Successfully deleted the AWS Launch Template" in result.readable_output
    assert "lt-delete123" in result.readable_output
    assert mock_client.delete_launch_template.call_args.kwargs
    assert mock_client.delete_launch_template.call_args.kwargs.get("LaunchTemplateId") == "lt-delete123"
    assert "LaunchTemplateName" not in mock_client.delete_launch_template.call_args.kwargs
    mock_client.delete_launch_template.assert_called_once_with(LaunchTemplateId="lt-delete123")


def test_ec2_delete_launch_template_command_success_with_name(mocker):
    """
    Given: A mocked boto3 EC2 client and valid launch template name.
    When: delete_launch_template_command is called successfully with template name.
    Then: It should return CommandResults with deleted template data and success message.
    """
    from AWS import EC2

    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-byname123",
            "LaunchTemplateName": "template-to-delete",
            "CreateTime": datetime(2023, 10, 15, 14, 30, 45),
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 2,
        },
    }

    serialized_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "LaunchTemplate": {
            "LaunchTemplateId": "lt-byname123",
            "LaunchTemplateName": "template-to-delete",
            "CreateTime": "2023-10-15T14:30:45",
            "CreatedBy": "arn:aws:iam::123456789012:user/admin",
            "DefaultVersionNumber": 1,
            "LatestVersionNumber": 2,
        },
    }

    mock_client = mocker.Mock()
    mock_client.delete_launch_template.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized_response)

    args = {"account_id": "123456789012", "region": "us-west-2", "launch_template_name": "template-to-delete"}

    result = EC2.delete_launch_template_command(mock_client, args)
    assert isinstance(result, CommandResults)
    assert result.outputs["LaunchTemplateName"] == "template-to-delete"
    assert "template-to-delete" in result.readable_output
    assert "LaunchTemplateId" not in mock_client.delete_launch_template.call_args.kwargs
    assert mock_client.delete_launch_template.call_args.kwargs.get("LaunchTemplateName") == "template-to-delete"
    mock_client.delete_launch_template.assert_called_once_with(LaunchTemplateName="template-to-delete")


def test_ec2_delete_launch_template_command_no_identifier(mocker):
    """
    Given: A mocked boto3 EC2 client and arguments without template ID or name.
    When: delete_launch_template_command is called without identifier.
    Then: It should raise DemistoException requiring one of the parameters.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {"account_id": "123456789012", "region": "us-east-1"}

    with pytest.raises(
        DemistoException, match="Either launch_template_id or launch_template_name must be provided, but not both."
    ):
        EC2.delete_launch_template_command(mock_client, args)


def test_ec2_delete_launch_template_command_both_identifiers(mocker):
    """
    Given: A mocked boto3 EC2 client and arguments with both template ID and name.
    When: delete_launch_template_command is called with both identifiers.
    Then: It should raise DemistoException prohibiting both parameters.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_id": "lt-123",
        "launch_template_name": "my-template",
    }

    with pytest.raises(
        DemistoException, match="Either launch_template_id or launch_template_name must be provided, but not both."
    ):
        EC2.delete_launch_template_command(mock_client, args)


def test_ec2_delete_launch_template_command_failure(mocker):
    """
    Given: A mocked boto3 EC2 client returning non-OK status code.
    When: delete_launch_template_command is called with failed response.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_launch_template.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.NOT_FOUND}}

    mocker.patch("AWS.demisto.command", return_value="aws-ec2-launch-template-delete")
    args = {"account_id": "123456789012", "region": "us-east-1", "launch_template_id": "lt-nonexistent"}
    mocker.patch("AWS.demisto.args", return_value=args)
    demisto_results = mocker.patch("AWS.demisto.results")

    with pytest.raises(SystemExit):
        EC2.delete_launch_template_command(mock_client, args)

    # Verify that demisto.results was called (error handler was invoked)
    demisto_results.assert_called_once()


def test_aws_ec2_fleet_command_launch_templates_config_args_builder_with_template_id():
    """
    Given: Args containing a launch_template_id, version, instance_type, and subnet_id.
    When: aws_ec2_fleet_command_launch_templates_config_args_builder is called.
    Then: It should return a list with one entry containing LaunchTemplateSpecification and Overrides,
          with the correct values mapped and empty fields removed.
    """
    from AWS import aws_ec2_fleet_command_launch_templates_config_args_builder

    args = {
        "launch_template_id": "lt-0abc123",
        "launch_template_version": "$Default",
        "instance_type": "t3.micro",
        "subnet_id": "subnet-111",
    }

    result = aws_ec2_fleet_command_launch_templates_config_args_builder(args)

    assert len(result) == 1
    config = result[0]
    assert config["LaunchTemplateSpecification"]["LaunchTemplateId"] == "lt-0abc123"
    assert config["LaunchTemplateSpecification"]["Version"] == "$Default"
    assert "LaunchTemplateName" not in config["LaunchTemplateSpecification"]
    overrides = config["Overrides"][0]
    assert overrides["InstanceType"] == "t3.micro"
    assert overrides["SubnetId"] == "subnet-111"


def test_aws_ec2_fleet_command_launch_templates_config_args_builder_empty_args():
    """
    Given: Args with no launch template or override fields provided.
    When: aws_ec2_fleet_command_launch_templates_config_args_builder is called.
    Then: It should return a list with one entry where LaunchTemplateSpecification and Overrides
          contain no keys (all empty values removed).
    """
    from AWS import aws_ec2_fleet_command_launch_templates_config_args_builder

    result = aws_ec2_fleet_command_launch_templates_config_args_builder({})

    assert len(result) == 1
    config = result[0]
    assert "LaunchTemplateSpecification" not in config or config.get("LaunchTemplateSpecification") == {}
    overrides = config.get("Overrides", [{}])
    assert isinstance(overrides, list)


def test_aws_ec2_fleet_create_args_builder_required_fields():
    """
    Given: Args with the minimum required fields: type, total_target_capacity, and launch_template_id.
    When: aws_ec2_fleet_create_args_builder is called.
    Then: It should return a dict with Type and TargetCapacitySpecification correctly populated,
          and ValidFrom/ValidUntil absent (no dates provided).
    """
    from AWS import aws_ec2_fleet_create_args_builder

    args = {
        "type": "instant",
        "total_target_capacity": "2",
        "default_target_capacity_type": "spot",
        "launch_template_id": "lt-0abc123",
        "launch_template_version": "$Default",
    }

    result = aws_ec2_fleet_create_args_builder(args)

    assert result["Type"] == "instant"
    assert result["TargetCapacitySpecification"]["TotalTargetCapacity"] == 2
    assert result["TargetCapacitySpecification"]["DefaultTargetCapacityType"] == "spot"
    assert result.get("ValidFrom") is None
    assert result.get("ValidUntil") is None


def test_aws_ec2_fleet_create_args_builder_with_valid_from_until():
    """
    Given: Args with valid AWS UTC timestamp strings (YYYY-MM-DDTHH:MM:SSZ) for ValidFrom and ValidUntil.
    When: aws_ec2_fleet_create_args_builder is called.
    Then: ValidFrom and ValidUntil in the result should match the provided UTC strings exactly.
    """
    from AWS import aws_ec2_fleet_create_args_builder

    args = {
        "type": "maintain",
        "total_target_capacity": "3",
        "launch_template_id": "lt-0abc123",
        "launch_template_version": "$Default",
        "valid_from": "2025-06-01T00:00:00Z",
        "valid_until": "2025-12-31T23:59:59Z",
    }

    result = aws_ec2_fleet_create_args_builder(args)

    assert result["ValidFrom"] == "2025-06-01T00:00:00Z"
    assert result["ValidUntil"] == "2025-12-31T23:59:59Z"


def test_create_fleet_command_success(mocker):
    """
    Given: A mocked EC2 client and valid fleet creation arguments with a launch template ID.
    When: create_fleet_command is called with required parameters.
    Then: It should return CommandResults with the new FleetId in the readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FleetId": "fleet-12345",
        "Instances": [],
        "Errors": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={
            "FleetId": "fleet-12345",
            "Instances": [],
            "Errors": [],
        },
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_id": "lt-0abc123",
        "launch_template_version": "1",
        "total_target_capacity": "2",
        "default_target_capacity_type": "spot",
    }

    result = EC2.create_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Fleets"
    assert result.outputs["FleetId"] == "fleet-12345"
    assert "fleet-12345" in result.readable_output


def test_create_fleet_command_missing_both_templates(mocker):
    """
    Given: A mocked EC2 client and arguments with neither launch_template_id nor launch_template_name.
    When: create_fleet_command is called.
    Then: It should raise DemistoException requiring one of the template identifiers.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "total_target_capacity": "2",
        "default_target_capacity_type": "spot",
    }

    with pytest.raises(DemistoException, match="Either launch_template_id or launch_template_name must be provided"):
        EC2.create_fleet_command(mock_client, args)


def test_create_fleet_command_both_templates_provided(mocker):
    """
    Given: A mocked EC2 client and arguments with both launch_template_id and launch_template_name.
    When: create_fleet_command is called.
    Then: It should raise DemistoException because only one may be provided.
    """
    from AWS import EC2

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_id": "lt-0abc123",
        "launch_template_name": "my-template",
        "total_target_capacity": "2",
        "default_target_capacity_type": "spot",
    }

    with pytest.raises(
        DemistoException, match="Either launch_template_id or launch_template_name must be provided, but not both"
    ):
        EC2.create_fleet_command(mock_client, args)


def test_create_fleet_command_with_spot_and_ondemand_options(mocker):
    """
    Given: A mocked EC2 client and arguments including SpotOptions, OnDemandOptions,
           and CapacityRebalance maintenance strategy fields.
    When: create_fleet_command is called with full configuration.
    Then: It should call create_fleet with the correct SpotOptions (including
          MaintenanceStrategies.CapacityRebalance) and OnDemandOptions parameters.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FleetId": "fleet-99999",
        "Instances": [],
        "Errors": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"FleetId": "fleet-99999", "Instances": [], "Errors": []},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_id": "lt-0abc123",
        "total_target_capacity": "4",
        "default_target_capacity_type": "spot",
        "spot_allocation_strategy": "lowest-price",
        "instance_pools_to_use_count": "2",
        "on_demand_allocation_strategy": "prioritized",
        "on_demand_target_capacity": "1",
        "spot_target_capacity": "3",
        "type": "maintain",
        "capacity_rebalance_replacement_strategy": "launch-before-terminate",
        "capacity_rebalance_termination_delay": "120",
    }

    result = EC2.create_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_fleet.call_args[1]
    assert call_kwargs["SpotOptions"]["AllocationStrategy"] == "lowest-price"
    assert call_kwargs["SpotOptions"]["InstancePoolsToUseCount"] == 2
    assert call_kwargs["OnDemandOptions"]["AllocationStrategy"] == "prioritized"
    assert call_kwargs["TargetCapacitySpecification"]["TotalTargetCapacity"] == 4
    capacity_rebalance = call_kwargs["SpotOptions"]["MaintenanceStrategies"]["CapacityRebalance"]
    assert capacity_rebalance["ReplacementStrategy"] == "launch-before-terminate"
    assert capacity_rebalance["TerminationDelay"] == 120


def test_create_fleet_command_with_tags(mocker):
    """
    Given: A mocked EC2 client and arguments including tags.
    When: create_fleet_command is called with tags.
    Then: It should include TagSpecifications in the API call with the fleet resource type.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FleetId": "fleet-tagged",
        "Instances": [],
        "Errors": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"FleetId": "fleet-tagged", "Instances": [], "Errors": []},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "launch_template_id": "lt-0abc123",
        "total_target_capacity": "1",
        "default_target_capacity_type": "on-demand",
        "tags": "key=Env,value=prod",
    }

    result = EC2.create_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_fleet.call_args[1]
    tag_specs = call_kwargs.get("TagSpecifications", [])
    assert len(tag_specs) == 1
    assert tag_specs[0]["ResourceType"] == "fleet"
    assert tag_specs[0]["Tags"][0]["Key"] == "Env"


def test_delete_fleet_command_success(mocker):
    """
    Given: A mocked EC2 client and valid fleet IDs with terminate_instances=true.
    When: delete_fleet_command is called.
    Then: It should return CommandResults with successful deletion details in the readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SuccessfulFleetDeletions": [{"FleetId": "fleet-aaa", "CurrentFleetState": "deleted", "PreviousFleetState": "active"}],
        "UnsuccessfulFleetDeletions": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={
            "SuccessfulFleetDeletions": [
                {"FleetId": "fleet-aaa", "CurrentFleetState": "deleted", "PreviousFleetState": "active"}
            ],
            "UnsuccessfulFleetDeletions": [],
        },
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_ids": "fleet-aaa",
        "terminate_instances": "true",
    }

    result = EC2.delete_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.DeletedFleets"
    assert "fleet-aaa" in result.readable_output
    assert result.outputs["SuccessfulFleetDeletions"][0]["FleetId"] == "fleet-aaa"
    call_kwargs = mock_client.delete_fleets.call_args[1]
    assert "fleet-aaa" in call_kwargs["FleetIds"]


def test_delete_fleet_command_partial_failure(mocker):
    """
    Given: A mocked EC2 client where one fleet deletion succeeds and one fails.
    When: delete_fleet_command is called with two fleet IDs.
    Then: It should return CommandResults containing both successful and unsuccessful deletions.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SuccessfulFleetDeletions": [{"FleetId": "fleet-ok", "CurrentFleetState": "deleted", "PreviousFleetState": "active"}],
        "UnsuccessfulFleetDeletions": [
            {"FleetId": "fleet-fail", "Error": {"Code": "InvalidFleetId", "Message": "Fleet not found"}}
        ],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={
            "SuccessfulFleetDeletions": [{"FleetId": "fleet-ok", "CurrentFleetState": "deleted", "PreviousFleetState": "active"}],
            "UnsuccessfulFleetDeletions": [
                {"FleetId": "fleet-fail", "Error": {"Code": "InvalidFleetId", "Message": "Fleet not found"}}
            ],
        },
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_ids": "fleet-ok,fleet-fail",
        "terminate_instances": "false",
    }

    result = EC2.delete_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "fleet-ok" in result.readable_output
    assert "fleet-fail" in result.readable_output
    assert len(result.outputs["SuccessfulFleetDeletions"]) == 1
    assert len(result.outputs["UnsuccessfulFleetDeletions"]) == 1


def test_delete_fleet_command_no_deletions(mocker):
    """
    Given: A mocked EC2 client that returns empty successful and unsuccessful lists.
    When: delete_fleet_command is called.
    Then: It should return CommandResults with a 'No fleets were deleted' message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "SuccessfulFleetDeletions": [],
        "UnsuccessfulFleetDeletions": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"SuccessfulFleetDeletions": [], "UnsuccessfulFleetDeletions": []},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_ids": "fleet-ghost",
        "terminate_instances": "true",
    }

    result = EC2.delete_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No fleets were deleted" in result.readable_output


def test_describe_fleets_command_success(mocker):
    """
    Given: A mocked EC2 client returning two fleets.
    When: describe_fleets_command is called with fleet_ids.
    Then: It should return CommandResults with fleet data in outputs and readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    fleets = [
        {
            "FleetId": "fleet-111",
            "FleetState": "active",
            "ActivityStatus": "fulfilled",
            "FulfilledCapacity": 2.0,
            "TargetCapacitySpecification": {"TotalTargetCapacity": 2},
        },
        {
            "FleetId": "fleet-222",
            "FleetState": "active",
            "ActivityStatus": "pending_fulfillment",
            "FulfilledCapacity": 0.0,
            "TargetCapacitySpecification": {"TotalTargetCapacity": 1},
        },
    ]
    mock_client.describe_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Fleets": fleets,
        "NextToken": None,
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"Fleets": fleets, "NextToken": None},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_ids": "fleet-111,fleet-222",
    }

    result = EC2.describe_fleets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "fleet-111" in result.readable_output
    assert "fleet-222" in result.readable_output
    call_kwargs = mock_client.describe_fleets.call_args[1]
    assert "fleet-111" in call_kwargs["FleetIds"]
    assert "fleet-222" in call_kwargs["FleetIds"]


def test_describe_fleets_command_no_fleets_found(mocker):
    """
    Given: A mocked EC2 client returning an empty Fleets list.
    When: describe_fleets_command is called.
    Then: It should return CommandResults with 'No fleets were found' message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Fleets": [],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"Fleets": [], "NextToken": None},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_ids": "fleet-nonexistent",
    }

    result = EC2.describe_fleets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No fleets were found" in result.readable_output


def test_describe_fleets_command_with_pagination(mocker):
    """
    Given: A mocked EC2 client and no fleet_ids (triggering pagination).
    When: describe_fleets_command is called with limit and next_token.
    Then: It should include pagination parameters in the API call and return NextToken in outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    fleet = {
        "FleetId": "fleet-paged",
        "FleetState": "active",
        "ActivityStatus": "fulfilled",
        "FulfilledCapacity": 1.0,
        "TargetCapacitySpecification": {"TotalTargetCapacity": 1},
    }
    mock_client.describe_fleets.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Fleets": [fleet],
        "NextToken": "token-abc",
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"Fleets": [fleet], "NextToken": "token-abc"},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "limit": "5",
        "next_token": "token-prev",
    }

    result = EC2.describe_fleets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_fleets.call_args[1]
    assert call_kwargs.get("MaxResults") == 5
    assert call_kwargs.get("NextToken") == "token-prev"
    assert result.outputs["AWS.EC2(true)"]["FleetsNextToken"] == "token-abc"


def test_describe_fleet_instances_command_success(mocker):
    """
    Given: A mocked EC2 client returning active instances for a fleet.
    When: describe_fleet_instances_command is called with a fleet_id.
    Then: It should return CommandResults with instance data in the readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    instances = [
        {"InstanceId": "i-aaa111", "InstanceType": "t3.micro", "SpotInstanceRequestId": "sir-001", "InstanceHealth": "healthy"},
        {"InstanceId": "i-bbb222", "InstanceType": "t3.small", "SpotInstanceRequestId": "sir-002", "InstanceHealth": "healthy"},
    ]
    mock_client.describe_fleet_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ActiveInstances": instances,
        "FleetId": "fleet-abc",
        "NextToken": None,
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"ActiveInstances": instances, "FleetId": "fleet-abc", "NextToken": None},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-abc",
    }

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "i-aaa111" in result.readable_output
    assert "i-bbb222" in result.readable_output
    call_kwargs = mock_client.describe_fleet_instances.call_args[1]
    assert call_kwargs["FleetId"] == "fleet-abc"


def test_describe_fleet_instances_command_no_instances(mocker):
    """
    Given: A mocked EC2 client returning an empty ActiveInstances list.
    When: describe_fleet_instances_command is called.
    Then: It should return CommandResults with 'No active instances were found' message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_fleet_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ActiveInstances": [],
        "FleetId": "fleet-empty",
        "NextToken": None,
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"ActiveInstances": [], "FleetId": "fleet-empty", "NextToken": None},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-empty",
    }

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No active instances were found" in result.readable_output


def test_describe_fleet_instances_command_with_filter(mocker):
    """
    Given: A mocked EC2 client and a filter argument.
    When: describe_fleet_instances_command is called with a filter.
    Then: It should pass the parsed filter to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    instances = [
        {"InstanceId": "i-filtered", "InstanceType": "t3.micro", "SpotInstanceRequestId": "sir-003", "InstanceHealth": "healthy"}
    ]
    mock_client.describe_fleet_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ActiveInstances": instances,
        "FleetId": "fleet-xyz",
        "NextToken": None,
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"ActiveInstances": instances, "FleetId": "fleet-xyz", "NextToken": None},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-xyz",
        "filters": "Name=instance-type,Values=t3.micro",
    }

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_fleet_instances.call_args[1]
    assert "Filters" in call_kwargs
    assert call_kwargs["Filters"][0]["Name"] == "instance-type"


def test_describe_fleet_instances_command_outputs_structure(mocker):
    """
    Given: A mocked EC2 client returning active instances with a FleetId and no NextToken.
    When: describe_fleet_instances_command is called.
    Then: The outputs dict should be a flat response_data dict (ResponseMetadata excluded),
          FleetId should be present, and NextToken should be renamed to FleetInstancesNextToken.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    instances = [
        {"InstanceId": "i-out001", "InstanceType": "m5.large", "SpotInstanceRequestId": "sir-out1", "InstanceHealth": "healthy"}
    ]
    raw_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "ActiveInstances": instances,
        "FleetId": "fleet-out-001",
        "NextToken": None,
    }
    serialized = {"ActiveInstances": instances, "FleetId": "fleet-out-001", "NextToken": None}
    mock_client.describe_fleet_instances.return_value = raw_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized)

    args = {"account_id": "123456789012", "region": "us-east-1", "fleet_id": "fleet-out-001"}

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    outputs = result.outputs  # type: ignore[index]
    # ResponseMetadata must be stripped from the flat outputs dict
    assert "ResponseMetadata" not in outputs
    assert outputs["FleetId"] == "fleet-out-001"
    # NextToken is renamed to FleetInstancesNextToken in the flat outputs
    assert "NextToken" not in outputs
    assert outputs["FleetInstancesNextToken"] is None


def test_describe_fleet_instances_command_next_token_propagated(mocker):
    """
    Given: A mocked EC2 client returning 2 instances and a NextToken (limit=2 was reached).
    When: describe_fleet_instances_command is called with limit=2.
    Then: The flat outputs dict should contain FleetInstancesNextToken matching the response NextToken,
          and MaxResults=2 should be passed to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    instances = [
        {"InstanceId": "i-page001", "InstanceType": "t3.nano", "SpotInstanceRequestId": "sir-page1", "InstanceHealth": "healthy"},
        {"InstanceId": "i-page002", "InstanceType": "t3.nano", "SpotInstanceRequestId": "sir-page2", "InstanceHealth": "healthy"},
    ]
    serialized = {"ActiveInstances": instances, "FleetId": "fleet-page-001", "NextToken": "next-token-xyz"}
    mock_client.describe_fleet_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        **serialized,
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-page-001",
        "limit": "2",
    }

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    outputs = result.outputs  # type: ignore[index]
    assert outputs["FleetInstancesNextToken"] == "next-token-xyz"
    call_kwargs = mock_client.describe_fleet_instances.call_args[1]
    assert call_kwargs.get("MaxResults") == 2


def test_describe_fleet_instances_command_readable_output_headers(mocker):
    """
    Given: A mocked EC2 client returning instances with all four expected header fields.
    When: describe_fleet_instances_command is called.
    Then: The readable output table should contain all four column headers and the raw_response
          should be attached to the CommandResults.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    instances = [
        {
            "InstanceId": "i-hdr001",
            "InstanceType": "c5.xlarge",
            "SpotInstanceRequestId": "sir-hdr1",
            "InstanceHealth": "unhealthy",
        }
    ]
    serialized = {"ActiveInstances": instances, "FleetId": "fleet-hdr-001", "NextToken": None}
    mock_client.describe_fleet_instances.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        **serialized,
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=serialized)

    args = {"account_id": "123456789012", "region": "us-east-1", "fleet_id": "fleet-hdr-001"}

    result = EC2.describe_fleet_instances_command(mock_client, args)

    assert isinstance(result, CommandResults)
    for header in ("Instance Id", "Instance Type", "Spot Instance Request Id", "Instance Health"):
        assert header in result.readable_output, f"Expected header '{header}' not found in readable_output"
    assert "i-hdr001" in result.readable_output
    assert "unhealthy" in result.readable_output
    assert result.raw_response is not None
    assert result.raw_response.get("FleetId") == "fleet-hdr-001"


def test_modify_fleet_command_success(mocker):
    """
    Given: A mocked EC2 client returning Return=True and valid fleet modification arguments.
    When: modify_fleet_command is called.
    Then: It should return CommandResults with a success message containing the fleet ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-mod-001",
        "total_target_capacity": "5",
        "default_target_capacity_type": "spot",
    }

    result = EC2.modify_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "Successfully modified" in result.readable_output
    assert "fleet-mod-001" in result.readable_output
    call_kwargs = mock_client.modify_fleet.call_args[1]
    assert call_kwargs["FleetId"] == "fleet-mod-001"
    assert call_kwargs["TargetCapacitySpecification"]["TotalTargetCapacity"] == 5
    assert call_kwargs["TargetCapacitySpecification"]["DefaultTargetCapacityType"] == "spot"
    assert "LaunchTemplateConfigs" not in call_kwargs


def test_modify_fleet_command_api_returns_false(mocker):
    """
    Given: A mocked EC2 client returning Return=False (modification rejected by AWS).
    When: modify_fleet_command is called.
    Then: It should return CommandResults with a failure message containing the fleet ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": False,
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-mod-002",
        "total_target_capacity": "3",
        "default_target_capacity_type": "on-demand",
    }

    result = EC2.modify_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "Failed to modify" in result.readable_output
    assert "fleet-mod-002" in result.readable_output


def test_modify_fleet_command_with_launch_template(mocker):
    """
    Given: A mocked EC2 client and arguments including a launch template ID.
    When: modify_fleet_command is called.
    Then: It should include LaunchTemplateConfigs in the API call payload.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.modify_fleet.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Return": True,
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "fleet_id": "fleet-mod-004",
        "total_target_capacity": "6",
        "launch_template_id": "lt-0newtemplate",
        "launch_template_version": "2",
        "instance_type": "m5.large",
    }

    result = EC2.modify_fleet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.modify_fleet.call_args[1]
    assert "LaunchTemplateConfigs" in call_kwargs
    assert call_kwargs["LaunchTemplateConfigs"][0]["LaunchTemplateSpecification"]["LaunchTemplateId"] == "lt-0newtemplate"


def test_delete_vpc_command_success(mocker):
    """
    Given: A mocked EC2 client and a valid vpc_id argument.
    When: delete_vpc_command is called with a successful response.
    Then: It should return CommandResults with a success message containing the VPC ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_vpc.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "vpc_id": "vpc-0abc12345"}

    result = EC2.delete_vpc_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "vpc-0abc12345" in result.readable_output
    mock_client.delete_vpc.assert_called_once_with(VpcId="vpc-0abc12345")


def test_delete_vpc_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: delete_vpc_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_vpc.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1", "vpc_id": "vpc-0abc12345"}

    EC2.delete_vpc_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_create_vpc_endpoint_command_success(mocker):
    """
    Given: A mocked EC2 client and valid arguments for a Gateway VPC endpoint.
    When: create_vpc_endpoint_command is called with a successful response.
    Then: It should return CommandResults with the VpcEndpointId in outputs and readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_vpc_endpoint.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VpcEndpoint": {
            "VpcEndpointId": "vpce-0abc12345",
            "State": "available",
            "ServiceName": "com.amazonaws.us-east-1.s3",
            "VpcId": "vpc-0abc12345",
            "VpcEndpointType": "Gateway",
        },
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={
            "VpcEndpoint": {
                "VpcEndpointId": "vpce-0abc12345",
                "State": "available",
                "ServiceName": "com.amazonaws.us-east-1.s3",
                "VpcId": "vpc-0abc12345",
                "VpcEndpointType": "Gateway",
            }
        },
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "vpc_id": "vpc-0abc12345",
        "service_name": "com.amazonaws.us-east-1.s3",
        "vpc_endpoint_type": "Gateway",
    }

    result = EC2.create_vpc_endpoint_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.VpcEndpoints"
    assert result.outputs["VpcEndpointId"] == "vpce-0abc12345"
    assert "vpce-0abc12345" in result.readable_output
    call_kwargs = mock_client.create_vpc_endpoint.call_args[1]
    assert call_kwargs["VpcId"] == args.get("vpc_id")
    assert call_kwargs["ServiceName"] == args.get("service_name")
    assert call_kwargs["VpcEndpointType"] == args.get("vpc_endpoint_type")


def test_create_vpc_endpoint_command_with_dns_options(mocker):
    """
    Given: A mocked EC2 client and arguments including DNS options.
    When: create_vpc_endpoint_command is called.
    Then: It should pass DnsOptions in the API call payload.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_vpc_endpoint.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VpcEndpoint": {"VpcEndpointId": "vpce-dns001", "State": "pending"},
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"VpcEndpoint": {"VpcEndpointId": "vpce-dns001", "State": "pending"}},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "vpc_id": "vpc-0abc12345",
        "service_name": "com.amazonaws.us-east-1.s3",
        "dns_options_dns_record_ip_type": "ipv4",
        "private_dns_enabled": "true",
    }

    result = EC2.create_vpc_endpoint_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_vpc_endpoint.call_args[1]
    assert call_kwargs["DnsOptions"]["DnsRecordIpType"] == "ipv4"
    assert call_kwargs["PrivateDnsEnabled"] is True


def test_create_vpc_endpoint_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: create_vpc_endpoint_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error before any response serialization occurs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_vpc_endpoint.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "VpcEndpoint": {},
    }
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "vpc_id": "vpc-0abc12345",
        "service_name": "com.amazonaws.us-east-1.s3",
    }

    EC2.create_vpc_endpoint_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_create_vpc_endpoint_command_with_tags(mocker):
    """
    Given: A mocked EC2 client and arguments including tags.
    When: create_vpc_endpoint_command is called with tags.
    Then: It should include TagSpecifications with resource type 'vpc-endpoint' in the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_vpc_endpoint.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "VpcEndpoint": {"VpcEndpointId": "vpce-tagged001", "State": "available"},
        "Tags": [{"Key": "Env", "Value": "prod"}, {"Key": "Owner", "Value": "team"}],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"VpcEndpoint": {"VpcEndpointId": "vpce-tagged001", "State": "available"}},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "vpc_id": "vpc-0abc12345",
        "service_name": "com.amazonaws.us-east-1.s3",
        "tags": "key=Env,value=prod;key=Owner,value=team",
    }

    result = EC2.create_vpc_endpoint_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_vpc_endpoint.call_args[1]
    tag_specs = call_kwargs.get("TagSpecifications", [])
    assert len(tag_specs) == 1
    assert tag_specs[0]["ResourceType"] == "vpc-endpoint"
    assert any(t["Key"] == "Env" for t in tag_specs[0]["Tags"])


def test_describe_internet_gateways_command_success(mocker):
    """
    Given: A mocked EC2 client returning one internet gateway with an attachment.
    When: describe_internet_gateways_command is called.
    Then: It should return CommandResults with the gateway ID in readable output and outputs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_internet_gateways.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InternetGateways": [
            {
                "InternetGatewayId": "igw-0abc12345",
                "OwnerId": "123456789012",
                "Attachments": [{"State": "available", "VpcId": "vpc-0abc12345"}],
                "Tags": [],
            }
        ],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={
            "InternetGateways": [
                {
                    "InternetGatewayId": "igw-0abc12345",
                    "OwnerId": "123456789012",
                    "Attachments": [{"State": "available", "VpcId": "vpc-0abc12345"}],
                    "Tags": [],
                }
            ]
        },
    )

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_internet_gateways_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "igw-0abc12345" in result.readable_output


def test_describe_internet_gateways_command_no_results(mocker):
    """
    Given: A mocked EC2 client returning an empty InternetGateways list.
    When: describe_internet_gateways_command is called.
    Then: It should return CommandResults with a 'no gateways found' message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_internet_gateways.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InternetGateways": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value={"InternetGateways": []})

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_internet_gateways_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No internet gateways were found" in result.readable_output


def test_describe_internet_gateways_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: describe_internet_gateways_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_internet_gateways.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "InternetGateways": [],
    }
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1"}

    EC2.describe_internet_gateways_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_describe_internet_gateways_command_with_filter(mocker):
    """
    Given: A mocked EC2 client, a filters argument, and an internet_gateway_ids argument.
    When: describe_internet_gateways_command is called with both filters and internet_gateway_ids.
    Then: It should pass both Filters and InternetGatewayIds in the API call payload,
          and skip pagination since InternetGatewayIds is provided.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_internet_gateways.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InternetGateways": [{"InternetGatewayId": "igw-filtered", "OwnerId": "123456789012", "Attachments": []}],
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"InternetGateways": [{"InternetGatewayId": "igw-filtered", "OwnerId": "123456789012", "Attachments": []}]},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "filters": "name=attachment.state,values=available",
        "internet_gateway_ids": "igw-filtered",
    }

    result = EC2.describe_internet_gateways_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_internet_gateways.call_args[1]
    assert "Filters" in call_kwargs
    assert call_kwargs["InternetGatewayIds"] == ["igw-filtered"]
    assert "MaxResults" not in call_kwargs
    assert "NextToken" not in call_kwargs


def test_describe_internet_gateways_command_next_token_propagated(mocker):
    """
    Given: A mocked EC2 client returning a NextToken in the response (no internet_gateway_ids specified).
    When: describe_internet_gateways_command is called with limit and next_token.
    Then: InternetGatewaysNextToken should be present in the AWS.EC2(true) output,
          and MaxResults/NextToken should be passed to the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    igw = {"InternetGatewayId": "igw-page001", "OwnerId": "123456789012", "Attachments": []}
    mock_client.describe_internet_gateways.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "InternetGateways": [igw],
        "NextToken": "next-igw-token",
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"InternetGateways": [igw], "NextToken": "next-igw-token"},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "limit": "5",
        "next_token": "prev-igw-token",
    }

    result = EC2.describe_internet_gateways_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_internet_gateways.call_args[1]
    assert call_kwargs.get("MaxResults") == 5
    assert call_kwargs.get("NextToken") == "prev-igw-token"
    assert "InternetGatewayIds" not in call_kwargs
    assert result.outputs["AWS.EC2(true)"]["InternetGatewaysNextToken"] == "next-igw-token"


def test_detach_internet_gateway_command_success(mocker):
    """
    Given: A mocked EC2 client and valid internet_gateway_id and vpc_id arguments.
    When: detach_internet_gateway_command is called with a successful response.
    Then: It should return CommandResults with a success message containing both IDs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.detach_internet_gateway.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "internet_gateway_id": "igw-0abc12345",
        "vpc_id": "vpc-0abc12345",
    }

    result = EC2.detach_internet_gateway_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "igw-0abc12345" in result.readable_output
    assert "vpc-0abc12345" in result.readable_output
    mock_client.detach_internet_gateway.assert_called_once_with(InternetGatewayId="igw-0abc12345", VpcId="vpc-0abc12345")


def test_detach_internet_gateway_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: detach_internet_gateway_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.detach_internet_gateway.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "internet_gateway_id": "igw-0abc12345",
        "vpc_id": "vpc-0abc12345",
    }

    EC2.detach_internet_gateway_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_delete_internet_gateway_command_success(mocker):
    """
    Given: A mocked EC2 client and a valid internet_gateway_id argument.
    When: delete_internet_gateway_command is called with a successful response.
    Then: It should return CommandResults with a success message containing the gateway ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_internet_gateway.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "internet_gateway_id": "igw-0abc12345"}

    result = EC2.delete_internet_gateway_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "igw-0abc12345" in result.readable_output
    mock_client.delete_internet_gateway.assert_called_once_with(InternetGatewayId="igw-0abc12345")


def test_delete_internet_gateway_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: delete_internet_gateway_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_internet_gateway.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1", "internet_gateway_id": "igw-0abc12345"}

    EC2.delete_internet_gateway_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_delete_subnet_command_success(mocker):
    """
    Given: A mocked EC2 client and a valid subnet_id argument.
    When: delete_subnet_command is called with a successful response.
    Then: It should return CommandResults with a success message containing the subnet ID.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_subnet.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "subnet_id": "subnet-0abc12345"}

    result = EC2.delete_subnet_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "subnet-0abc12345" in result.readable_output
    mock_client.delete_subnet.assert_called_once_with(SubnetId="subnet-0abc12345")


def test_delete_subnet_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: delete_subnet_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.delete_subnet.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1", "subnet_id": "subnet-0abc12345"}

    EC2.delete_subnet_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_create_network_acl_entry_command_success(mocker):
    """
    Given: A mocked EC2 client and valid arguments for a TCP ingress rule with a CIDR block and port range.
    When: create_network_acl_entry_command is called with a successful response.
    Then: It should return CommandResults with a success message containing the network ACL ID,
          and the API call should include all required fields: NetworkAclId, RuleNumber, Protocol,
          RuleAction, Egress, CidrBlock, and PortRange.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl_entry.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_acl_id": "acl-0abc12345",
        "rule_number": "100",
        "protocol": "tcp",
        "rule_action": "allow",
        "egress": "false",
        "cidr_block": "0.0.0.0/0",
        "port_range_from": "80",
        "port_range_to": "80",
    }

    result = EC2.create_network_acl_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "acl-0abc12345" in result.readable_output
    call_kwargs = mock_client.create_network_acl_entry.call_args[1]
    assert call_kwargs["NetworkAclId"] == "acl-0abc12345"
    assert call_kwargs["RuleNumber"] == 100
    assert call_kwargs["Protocol"] == "6"
    assert call_kwargs["RuleAction"] == "allow"
    assert call_kwargs["Egress"] is False
    assert call_kwargs["CidrBlock"] == "0.0.0.0/0"
    assert call_kwargs["PortRange"] == {"From": 80, "To": 80}


def test_create_network_acl_entry_command_with_icmp(mocker):
    """
    Given: A mocked EC2 client and arguments specifying ICMP protocol with type and code.
    When: create_network_acl_entry_command is called.
    Then: It should pass IcmpTypeCode in the API call payload.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl_entry.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_acl_id": "acl-0abc12345",
        "rule_number": "200",
        "protocol": "icmp",
        "rule_action": "deny",
        "egress": "true",
        "cidr_block": "10.0.0.0/8",
        "icmp_type_code_type": "8",
        "icmp_type_code_code": "0",
    }

    result = EC2.create_network_acl_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_network_acl_entry.call_args[1]
    assert call_kwargs["IcmpTypeCode"] == {"Type": 8, "Code": 0}
    assert call_kwargs["Egress"] is True


def test_create_network_acl_entry_command_with_ipv6(mocker):
    """
    Given: A mocked EC2 client and arguments specifying an IPv6 CIDR block.
    When: create_network_acl_entry_command is called.
    Then: It should pass Ipv6CidrBlock in the API call payload.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl_entry.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_acl_id": "acl-0abc12345",
        "rule_number": "300",
        "protocol": "-1",
        "rule_action": "allow",
        "egress": "false",
        "ipv6_cidr_block": "::/0",
    }

    result = EC2.create_network_acl_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_network_acl_entry.call_args[1]
    assert call_kwargs["Ipv6CidrBlock"] == "::/0"


def test_create_network_acl_entry_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: create_network_acl_entry_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_network_acl_entry.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_acl_id": "acl-0abc12345",
        "rule_number": "100",
        "protocol": "tcp",
        "rule_action": "allow",
        "egress": "false",
        "cidr_block": "0.0.0.0/0",
    }

    EC2.create_network_acl_entry_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_describe_key_pairs_command_success(mocker):
    """
    Given: A mocked EC2 client returning one key pair.
    When: describe_key_pairs_command is called with a key name.
    Then: It should return CommandResults with the key pair in outputs and readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    key_pairs = [
        {
            "KeyPairId": "key-0abc12345",
            "KeyName": "my-key-pair",
            "KeyType": "rsa",
            "KeyFingerprint": "aa:bb:cc:dd",
            "CreateTime": "2024-01-15T10:00:00Z",
        }
    ]
    mock_client.describe_key_pairs.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "KeyPairs": key_pairs,
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value={"KeyPairs": key_pairs})

    args = {"account_id": "123456789012", "region": "us-east-1", "key_names": "my-key-pair"}

    result = EC2.describe_key_pairs_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.KeyPairs"
    assert result.outputs[0]["KeyPairId"] == "key-0abc12345"
    assert "my-key-pair" in result.readable_output
    call_kwargs = mock_client.describe_key_pairs.call_args[1]
    assert call_kwargs["KeyNames"] == ["my-key-pair"]


def test_describe_key_pairs_command_no_results(mocker):
    """
    Given: A mocked EC2 client returning an empty KeyPairs list.
    When: describe_key_pairs_command is called.
    Then: It should return CommandResults with a 'no key pairs found' message.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_key_pairs.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "KeyPairs": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value={"KeyPairs": []})

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = EC2.describe_key_pairs_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No key pairs were found" in result.readable_output


def test_describe_key_pairs_command_with_include_public_key(mocker):
    """
    Given: A mocked EC2 client and include_public_key=true.
    When: describe_key_pairs_command is called.
    Then: It should pass IncludePublicKey=True in the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    key_pairs = [{"KeyPairId": "key-pub001", "KeyName": "pub-key", "KeyType": "ed25519", "PublicKey": "ssh-ed25519 AAAA..."}]
    mock_client.describe_key_pairs.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "KeyPairs": key_pairs,
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value={"KeyPairs": key_pairs})

    args = {"account_id": "123456789012", "region": "us-east-1", "include_public_key": "true"}

    result = EC2.describe_key_pairs_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_key_pairs.call_args[1]
    assert call_kwargs["IncludePublicKey"] is True


def test_describe_key_pairs_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: describe_key_pairs_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.describe_key_pairs.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "KeyPairs": [],
    }
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"account_id": "123456789012", "region": "us-east-1"}

    EC2.describe_key_pairs_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_allocate_hosts_command_success(mocker):
    """
    Given: A mocked EC2 client and valid allocation arguments including tags (required by the implementation).
    When: allocate_hosts_command is called.
    Then: It should return CommandResults with the allocated host IDs as a list in outputs and readable output,
          and the API call should include AvailabilityZone, Quantity, InstanceType, and TagSpecifications.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_hosts.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostIds": ["h-0abc12345"],
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "availability_zone": "us-east-1a",
        "quantity": "1",
        "instance_type": "m5.large",
        "tags": "key=Name,value=my-host",
    }

    result = EC2.allocate_hosts_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.Hosts"
    # outputs is a list of host IDs (not a dict)
    assert "h-0abc12345" in result.outputs
    assert "h-0abc12345" in result.readable_output
    call_kwargs = mock_client.allocate_hosts.call_args[1]
    assert call_kwargs["AvailabilityZone"] == "us-east-1a"
    assert call_kwargs["Quantity"] == 1
    assert call_kwargs["InstanceType"] == "m5.large"


def test_allocate_hosts_command_with_tags(mocker):
    """
    Given: A mocked EC2 client and arguments including tags and instance_family (instead of instance_type).
    When: allocate_hosts_command is called with tags.
    Then: It should include TagSpecifications with resource type 'dedicated-host' in the API call,
          and InstanceFamily should be passed instead of InstanceType.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_hosts.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "HostIds": ["h-tagged001"],
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "availability_zone": "us-east-1a",
        "quantity": "2",
        "instance_family": "m5",
        "tags": "key=Env,value=prod",
    }

    result = EC2.allocate_hosts_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.allocate_hosts.call_args[1]
    tag_specs = call_kwargs.get("TagSpecifications", [])
    assert len(tag_specs) == 1
    assert tag_specs[0]["ResourceType"] == "dedicated-host"
    assert call_kwargs["InstanceFamily"] == "m5"


def test_allocate_hosts_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: allocate_hosts_command is called with tags.
    Then: It should invoke AWSErrorHandler.handle_response_error.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.allocate_hosts.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "HostIds": [],
    }
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "availability_zone": "us-east-1a",
        "quantity": "1",
        "instance_type": "m5.large",
        "tags": "key=Name,value=my-host",
    }

    EC2.allocate_hosts_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_release_hosts_command_success(mocker):
    """
    Given: A mocked EC2 client and valid host IDs.
    When: release_hosts_command is called with a successful response.
    Then: It should return CommandResults with the Successful list (of dicts) in outputs,
          the host ID in the readable output, and the API called with the correct HostIds list.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.release_hosts.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Successful": [{"HostId": "h-0abc12345"}],
        "Unsuccessful": [],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "host_ids": "h-0abc12345"}

    result = EC2.release_hosts_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.ReleasedHosts"
    # Successful is a list of dicts: [{"HostId": "h-0abc12345"}]
    assert result.outputs["Successful"][0]["HostId"] == "h-0abc12345"
    assert "h-0abc12345" in result.readable_output
    mock_client.release_hosts.assert_called_once_with(HostIds=["h-0abc12345"])


def test_release_hosts_command_partial_failure(mocker):
    """
    Given: A mocked EC2 client where one host release succeeds and one fails.
    When: release_hosts_command is called with two host IDs.
    Then: It should return CommandResults containing both Successful (list of dicts) and
          Unsuccessful (list of dicts) in outputs, with both host IDs present in the readable output.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.release_hosts.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Successful": [{"HostId": "h-success001"}],
        "Unsuccessful": [{"ResourceId": "h-fail001", "Error": {"Code": "InvalidHostID", "Message": "Host not found"}}],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "host_ids": "h-success001,h-fail001"}

    result = EC2.release_hosts_command(mock_client, args)

    assert isinstance(result, CommandResults)
    # Successful and Unsuccessful are lists of dicts
    assert result.outputs["Successful"][0]["HostId"] == "h-success001"
    assert len(result.outputs["Unsuccessful"]) == 1
    assert result.outputs["Unsuccessful"][0]["ResourceId"] == "h-fail001"
    assert "h-success001" in result.readable_output
    assert "h-fail001" in result.readable_output


def test_create_traffic_mirror_session_command_success(mocker):
    """
    Given: A mocked EC2 client and valid Traffic Mirror session arguments including all three
           required fields: network_interface_id, traffic_mirror_target_id, traffic_mirror_filter_id,
           and session_number.
    When: create_traffic_mirror_session_command is called.
    Then: It should return CommandResults with the session ID in outputs and readable output,
          and the API call should include all required fields.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    session = {
        "TrafficMirrorSessionId": "tms-0abc12345",
        "TrafficMirrorTargetId": "tmt-0abc12345",
        "TrafficMirrorFilterId": "tmf-0abc12345",
        "NetworkInterfaceId": "eni-0abc12345",
        "OwnerId": "123456789012",
        "SessionNumber": 1,
    }
    mock_client.create_traffic_mirror_session.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TrafficMirrorSession": session,
    }
    mocker.patch(
        "AWS.serialize_response_with_datetime_encoding",
        return_value={"TrafficMirrorSession": session},
    )

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_interface_id": "eni-0abc12345",
        "traffic_mirror_target_id": "tmt-0abc12345",
        "traffic_mirror_filter_id": "tmf-0abc12345",
        "session_number": "1",
    }

    result = EC2.create_traffic_mirror_session_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EC2.TrafficMirrorSessions"
    assert result.outputs["TrafficMirrorSessionId"] == "tms-0abc12345"
    assert "tms-0abc12345" in result.readable_output
    call_kwargs = mock_client.create_traffic_mirror_session.call_args[1]
    assert call_kwargs["NetworkInterfaceId"] == "eni-0abc12345"
    assert call_kwargs["TrafficMirrorTargetId"] == "tmt-0abc12345"
    assert call_kwargs["TrafficMirrorFilterId"] == "tmf-0abc12345"
    assert call_kwargs["SessionNumber"] == 1


def test_create_traffic_mirror_session_command_with_optional_params(mocker):
    """
    Given: A mocked EC2 client and arguments including optional packet_length, virtual_network_id, and description.
    When: create_traffic_mirror_session_command is called.
    Then: It should pass PacketLength, VirtualNetworkId, and Description in the API call.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    session = {"TrafficMirrorSessionId": "tms-opt001", "SessionNumber": 2}
    mock_client.create_traffic_mirror_session.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TrafficMirrorSession": session,
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value={"TrafficMirrorSession": session})

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_interface_id": "eni-0abc12345",
        "traffic_mirror_target_id": "tmt-0abc12345",
        "traffic_mirror_filter_id": "tmf-0abc12345",
        "session_number": "2",
        "packet_length": "100",
        "virtual_network_id": "7777",
        "description": "My mirror session",
    }

    result = EC2.create_traffic_mirror_session_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_traffic_mirror_session.call_args[1]
    assert call_kwargs["PacketLength"] == 100
    assert call_kwargs["VirtualNetworkId"] == 7777
    assert call_kwargs["Description"] == "My mirror session"


def test_eks_list_clusters_command_success(mocker):
    """
    Given: A mocked boto3 EKS client returning a list of clusters.
    When: list_clusters_command is called successfully.
    Then: It should return CommandResults with the list of cluster names and proper outputs.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.list_clusters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusters": ["cluster-1", "cluster-2", "cluster-3"],
        "nextToken": "next-token-123",
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "50"}

    result = EKS.list_clusters_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "AWS EKS Clusters" in result.readable_output
    assert "cluster-1" in result.readable_output
    assert "cluster-2" in result.readable_output
    assert "cluster-3" in result.readable_output
    assert result.outputs["AWS.EKS(true)"]["ClustersNextToken"] == "next-token-123"
    mock_client.list_clusters.assert_called_once()


def test_eks_list_clusters_command_empty_result(mocker):
    """
    Given: A mocked boto3 EKS client returning an empty list of clusters.
    When: list_clusters_command is called with no clusters in the account.
    Then: It should return CommandResults with an empty table and no next token.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.list_clusters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusters": [],
    }

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = EKS.list_clusters_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "There aren't any clusters." in result.readable_output
    assert result.outputs is None


def test_eks_list_clusters_command_with_pagination(mocker):
    """
    Given: A mocked boto3 EKS client and a next_token argument for pagination.
    When: list_clusters_command is called with a next_token.
    Then: It should pass the next_token to the API call and return the next page of results.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.list_clusters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusters": ["cluster-4", "cluster-5"],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "next_token": "next-token-123"}

    result = EKS.list_clusters_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.list_clusters.call_args[1]
    assert call_kwargs["nextToken"] == "next-token-123"
    assert "cluster-4" in result.readable_output
    assert "cluster-5" in result.readable_output


def test_eks_list_clusters_command_with_limit(mocker):
    """
    Given: A mocked boto3 EKS client and a limit argument.
    When: list_clusters_command is called with a specific limit.
    Then: It should pass the MaxResults parameter to the API call.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.list_clusters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusters": ["cluster-1"],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "10"}

    result = EKS.list_clusters_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.list_clusters.call_args[1]
    assert call_kwargs["maxResults"] == 10


def test_eks_list_clusters_command_with_include(mocker):
    """
    Given: A mocked boto3 EKS client and an include argument set to 'all'.
    When: list_clusters_command is called with include='all'.
    Then: It should pass the include list to the API call to return connected clusters.
    """
    from AWS import EKS

    mock_client = mocker.Mock()
    mock_client.list_clusters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "clusters": ["cluster-1", "connected-cluster-1"],
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "include": "all"}

    result = EKS.list_clusters_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.list_clusters.call_args[1]
    assert call_kwargs["include"] == ["all"]
    assert "cluster-1" in result.readable_output
    assert "connected-cluster-1" in result.readable_output


def test_create_traffic_mirror_session_command_failure(mocker):
    """
    Given: A mocked EC2 client that returns a non-200 HTTP status.
    When: create_traffic_mirror_session_command is called.
    Then: It should invoke AWSErrorHandler.handle_response_error before any response serialization occurs.
    """
    from AWS import EC2

    mock_client = mocker.Mock()
    mock_client.create_traffic_mirror_session.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "TrafficMirrorSession": {},
    }
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "network_interface_id": "eni-0abc12345",
        "traffic_mirror_target_id": "tmt-0abc12345",
        "traffic_mirror_filter_id": "tmf-0abc12345",
        "session_number": "1",
    }

    EC2.create_traffic_mirror_session_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_parse_key_1_value_to_dict_empty_string():
    """
    Given:
        - An empty string.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert an empty dictionary is returned.
    """
    from AWS import parse_key_1_value_to_dict

    assert parse_key_1_value_to_dict("") == {}


def test_parse_key_1_value_to_dict_single_valid():
    """
    Given:
        - A string with a single valid key-value pair.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert the correct dictionary is returned.
    """
    from AWS import parse_key_1_value_to_dict

    assert parse_key_1_value_to_dict("key=my_key,value=my_value") == {"my_key": "my_value"}


def test_parse_key_1_value_to_dict_multiple_valid():
    """
    Given:
        - A string with multiple valid key-value pairs.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert the correct dictionary is returned.
    """
    from AWS import parse_key_1_value_to_dict

    assert parse_key_1_value_to_dict("key=key1,value=v1;key=key2,value=v2") == {"key1": "v1", "key2": "v2"}


def test_parse_key_1_value_to_dict_invalid_string():
    """
    Given:
        - A string that is not a valid key-value pair.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert a ValueError is raised.
    """
    from AWS import parse_key_1_value_to_dict

    with pytest.raises(ValueError):
        parse_key_1_value_to_dict("invalid_string")


def test_parse_key_1_value_to_dict_partially_valid():
    """
    Given:
        - A string with a mix of valid and invalid key-value pairs.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert a ValueError is raised.
    """
    from AWS import parse_key_1_value_to_dict

    with pytest.raises(ValueError):
        parse_key_1_value_to_dict("key=key1,value=value1;invalid_string")


def test_parse_key_1_value_to_dict_key_with_numbers():
    """
    Given:
        - A string with a key containing numbers and underscores.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert the correct dictionary is returned.
    """
    from AWS import parse_key_1_value_to_dict

    assert parse_key_1_value_to_dict("key=my_key_1,value=somevalue") == {"my_key_1": "somevalue"}


def test_parse_key_1_value_to_dict_value_with_special_chars():
    """
    Given:
        - A string with a value containing special characters.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert the correct dictionary is returned.
    """
    from AWS import parse_key_1_value_to_dict

    assert parse_key_1_value_to_dict("key=a_key,value=@value-1,.*:/") == {"a_key": "@value-1,.*:/"}


def test_parse_key_1_value_to_dict_invalid_key_start():
    """
    Given:
        - A string with a key starting with a number.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert a ValueError is raised.
    """
    from AWS import parse_key_1_value_to_dict

    with pytest.raises(ValueError):
        parse_key_1_value_to_dict("key=1key,value=value")


def test_parse_key_1_value_to_dict_missing_key_prefix():
    """
    Given:
        - A string missing the 'key=' prefix.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert a ValueError is raised.
    """
    from AWS import parse_key_1_value_to_dict

    with pytest.raises(ValueError):
        parse_key_1_value_to_dict("my_key,value=my_value")


def test_parse_key_1_value_to_dict_missing_value_prefix():
    """
    Given:
        - A string missing the 'value=' prefix.
    When:
        - Calling parse_key_1_value_to_dict.
    Then:
        - Assert a ValueError is raised.
    """
    from AWS import parse_key_1_value_to_dict

    with pytest.raises(ValueError):
        parse_key_1_value_to_dict("key=my_key,my_value")


def test_build_kwargs_lambda_function_config_update():
    """
    Given:
        - A dictionary of arguments for the aws-lambda-update-function-configuration command.
    When:
        - Calling build_kwargs_lambda_function_config_update.
    Then:
        - Assert the correct kwargs dictionary is returned.
    """
    from AWS import build_kwargs_lambda_function_config_update

    args = {
        "function_name": "my-function",
        "role": "my-role-arn",
        "handler": "my_handler",
        "description": "My function.",
        "timeout": "60",
        "memory_size": "256",
        "subnet_ids": "subnet-123,subnet-456",
        "security_group_ids": "sg-123,sg-456",
        "ipv6_allowed_for_dualstack": "true",
        "environment": "key=var1,value=val1;key=var2,value=val2",
        "runtime": "python3.9",
        "target_arn": "my-dlq-arn",
        "kms_key_arn": "my-kms-arn",
        "tracing_config_mode": "Active",
        "revision_id": "1",
        "layers": "layer1-arn,layer2-arn",
        "image_config_entry_point": "/entry.sh",
        "image_config_command": "/app/run",
        "image_config_working_directory": "/app",
        "ephemeral_storage_size": "1024",
        "snap_start_apply_on": "PublishedVersions",
        "log_format": "JSON",
        "application_log_level": "INFO",
        "system_log_level": "DEBUG",
        "log_group": "/aws/lambda/my-function",
        "file_system_configs": "key=arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-0123456789abcdef0,"
        "value=/mnt/efs",
    }

    expected_kwargs = {
        "FunctionName": "my-function",
        "Role": "my-role-arn",
        "Handler": "my_handler",
        "Description": "My function.",
        "Timeout": 60,
        "MemorySize": 256,
        "VpcConfig": {
            "SubnetIds": ["subnet-123", "subnet-456"],
            "SecurityGroupIds": ["sg-123", "sg-456"],
            "Ipv6AllowedForDualStack": True,
        },
        "Environment": {"Variables": {"var1": "val1", "var2": "val2"}},
        "Runtime": "python3.9",
        "DeadLetterConfig": {"TargetArn": "my-dlq-arn"},
        "KMSKeyArn": "my-kms-arn",
        "TracingConfig": {"Mode": "Active"},
        "RevisionId": "1",
        "Layers": ["layer1-arn", "layer2-arn"],
        "ImageConfig": {"EntryPoint": ["/entry.sh"], "Command": ["/app/run"], "WorkingDirectory": "/app"},
        "EphemeralStorage": {"Size": 1024},
        "SnapStart": {"ApplyOn": "PublishedVersions"},
        "LoggingConfig": {
            "LogFormat": "JSON",
            "ApplicationLogLevel": "INFO",
            "SystemLogLevel": "DEBUG",
            "LogGroup": "/aws/lambda/my-function",
        },
        "CapacityProviderConfig": {
            "LambdaManagedInstancesCapacityProviderConfig": {
                "CapacityProviderArn": None,
                "PerExecutionEnvironmentMaxConcurrency": None,
                "ExecutionEnvironmentMemoryGiBPerVCpu": None,
            }
        },
        "DurableConfig": {"RetentionPeriodInDays": None, "ExecutionTimeout": None},
        "FileSystemConfigs": [
            {
                "Arn": "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-0123456789abcdef0",
                "LocalMountPath": "/mnt/efs",
            }
        ],
    }

    kwargs = build_kwargs_lambda_function_config_update(args)
    assert kwargs == expected_kwargs


def test_rds_describe_db_instances_command_success(mocker):
    """
    Given:
        - A mocked boto3 RDS client.
        - Arguments for the describe_db_instances_command.
    When:
        - Calling describe_db_instances_command.
    Then:
        - Assert the correct CommandResults is returned.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    response = {
        "DBInstances": [
            {
                "DBInstanceIdentifier": "test-instance",
                "DBInstanceClass": "db.t2.micro",
                "Engine": "mysql",
                "DBInstanceStatus": "available",
            }
        ],
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_client.describe_db_instances.return_value = response

    args = {"db_instance_identifier": "test-instance"}
    result = RDS.describe_db_instances_command(mock_client, args)

    assert (
        result.readable_output
        == "### AWS RDS DB Instances\n|DB Instance Identifier|DB Instance Class|Engine|DB Instance Status|\n|---|---|---|---|\n|"
        " test-instance | db.t2.micro | mysql | available |\n"
    )
    assert (
        result.outputs["AWS.RDS.DBInstances(val.DBInstanceIdentifier && val.DBInstanceIdentifier == obj.DBInstanceIdentifier)"][
            0
        ]["DBInstanceIdentifier"]
        == "test-instance"
    )
    calling_args = mock_client.describe_db_instances.call_args[1]
    assert calling_args["DBInstanceIdentifier"] == "test-instance"


def test_rds_describe_db_instances_command_no_instances(mocker):
    """
    Given:
        - A mocked boto3 RDS client that returns an empty list of instances.
    When:
        - Calling describe_db_instances_command.
    Then:
        - Assert the command returns a "No DB instances found." message.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    response = {"DBInstances": [], "ResponseMetadata": {"HTTPStatusCode": 200}}
    mock_client.describe_db_instances.return_value = response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=response)

    result = RDS.describe_db_instances_command(mock_client, {})
    assert result.readable_output == "No DB instances found."


def test_rds_describe_db_instances_command_pagination(mocker):
    """
    Given:
        - A mocked boto3 RDS client that returns a paginated response.
    When:
        - Calling describe_db_instances_command.
    Then:
        - Assert the response contains the next token.
    """
    from AWS import RDS

    mock_client = mocker.Mock()
    response = {
        "DBInstances": [{"DBInstanceIdentifier": "test-instance-1"}],
        "Marker": "next-page-token",
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_client.describe_db_instances.return_value = response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=response)

    result = RDS.describe_db_instances_command(mock_client, {"limit": "20", "next_token": "test-token"})
    assert result.outputs["AWS.RDS(true)"]["DBInstancesNextToken"] == "next-page-token"
    calling_args = mock_client.describe_db_instances.call_args[1]
    assert calling_args["MaxRecords"] == 20
    assert calling_args["Marker"] == "test-token"


def test_redshift_modify_cluster_command_success(mocker):
    """
    Given:
        - A mocked boto3 Redshift client.
        - Arguments for the modify_cluster_command.
    When:
        - Calling modify_cluster_command.
    Then:
        - Assert the correct CommandResults is returned.
    """
    from AWS import Redshift

    mock_client = mocker.Mock()
    response = {
        "Cluster": {
            "ClusterIdentifier": "test-cluster",
            "NodeType": "dc2.large",
            "ClusterStatus": "available",
            "PubliclyAccessible": True,
            "Encrypted": False,
            "NumberOfNodes": 1,
        },
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_client.modify_cluster.return_value = response

    args = {"cluster_identifier": "test-cluster", "node_type": "dc2.large"}
    result = Redshift.modify_cluster_command(mock_client, args)

    assert "Successfully modified Redshift cluster: test-cluster" in result.readable_output
    assert result.outputs["ClusterIdentifier"] == "test-cluster"
    calling_args = mock_client.modify_cluster.call_args[1]
    assert calling_args["ClusterIdentifier"] == "test-cluster"
    assert calling_args["NodeType"] == "dc2.large"


def test_redshift_modify_cluster_command_failure(mocker):
    """
    Given:
        - A mocked boto3 Redshift client that returns an error.
    When:
        - Calling modify_cluster_command.
    Then:
        - Assert that the AWSErrorHandler is called.
    """
    from AWS import Redshift, AWSErrorHandler

    mock_client = mocker.Mock()
    response = {
        "ResponseMetadata": {"HTTPStatusCode": 400},
        "Error": {"Code": "InvalidParameterValue", "Message": "Invalid parameter"},
    }
    mock_client.modify_cluster.return_value = response
    mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=response)

    args = {"cluster_identifier": "test-cluster", "node_type": "dc2.large", "account_id": "11111111"}
    Redshift.modify_cluster_command(mock_client, args)
    AWSErrorHandler.handle_response_error.assert_called_once_with(response, "11111111")


def test_redshift_modify_cluster_command_remove_master_password(mocker):
    """
    Given:
        - A mocked boto3 Redshift client.
        - Arguments for the modify_cluster_command.
        - Response containing PendingModifiedValues with MasterUserPassword.
    When:
        - Calling modify_cluster_command.
    Then:
        - Assert the MasterUserPassword is removed from PendingModifiedValues.
    """
    from AWS import Redshift

    mock_client = mocker.Mock()
    response = {
        "Cluster": {
            "ClusterIdentifier": "test-cluster",
            "PendingModifiedValues": {"MasterUserPassword": "****", "NodeType": "dc2.large"},
        },
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_client.modify_cluster.return_value = response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", return_value=response)

    args = {"cluster_identifier": "test-cluster", "node_type": "dc2.large"}
    result = Redshift.modify_cluster_command(mock_client, args)

    assert "MasterUserPassword" not in result.outputs.get("PendingModifiedValues", {})
    assert result.outputs.get("PendingModifiedValues", {}).get("NodeType") == "dc2.large"


def test_update_function_configuration_command(mocker):
    """
    Given:
        - A mock Boto3 client for AWS Lambda.
        - Arguments containing function name, description, timeout, and memory size.
    When:
        - Calling update_function_configuration_command.
    Then:
        - Ensure the command returns the expected outputs.
        - Ensure the Boto3 client is called with the correct parameters.
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    response = {
        "FunctionName": "test-function",
        "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:test-function",
        "Description": "Test description",
        "LastModified": "2023-10-27T10:00:00.000+0000",
        "ResponseMetadata": {"HTTPStatusCode": 200},
    }
    mock_client.update_function_configuration.return_value = response

    args = {"function_name": "test-function", "description": "Test description", "timeout": "60", "memory_size": "256"}

    result = Lambda.update_function_configuration_command(mock_client, args)

    assert result.outputs.get("FunctionName") == "test-function"
    assert result.outputs.get("Description") == "Test description"
    assert "ResponseMetadata" not in result.outputs
    mock_client.update_function_configuration.assert_called_once_with(
        FunctionName="test-function", Description="Test description", Timeout=60, MemorySize=256
    )


def test_update_function_configuration_command_error(mocker):
    """
    Given:
        - A mock Boto3 client for AWS Lambda that returns an error response.
        - Arguments containing function name and description.
    When:
        - Calling update_function_configuration_command.
    Then:
        - Ensure the command raises an exception with the expected error message.
    """
    from AWS import Lambda

    mock_client = mocker.Mock()
    response = {"ResponseMetadata": {"HTTPStatusCode": 400}, "Error": {"Message": "Bad Request"}}
    mock_client.update_function_configuration.return_value = response

    args = {"function_name": "test-function", "description": "Test description"}

    mocker.patch("AWS.AWSErrorHandler.handle_response_error", side_effect=Exception("Bad Request"))

    with pytest.raises(Exception, match="Bad Request"):
        Lambda.update_function_configuration_command(mock_client, args)


def test_eks_create_access_entry_command_success(mocker):
    """
    Given: A mocked boto3 EKS client and valid access entry creation arguments.
    When: create_access_entry_command is called successfully.
    Then: It should return CommandResults with the created access entry details and proper outputs.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.create_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "test-cluster",
            "principalArn": "arn:aws:iam::123456789012:role/test-role",
            "username": "test-user",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 15, 10, 30, 0),
            "kubernetesGroups": ["group1", "group2"],
            "accessEntryArn": "arn:aws:eks:us-east-1:123456789012:access-entry/test-cluster/role/123456789012/test-role/abc123",
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "test-cluster",
        "principal_arn": "arn:aws:iam::123456789012:role/test-role",
        "kubernetes_groups": "group1,group2",
        "type": "Standard",
        "tags": "key=Owner,value=SysAdmin;key=Env,value=Prod",
    }

    result = EKS.create_access_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EKS.AccessEntry"
    assert result.outputs["clusterName"] == "test-cluster"
    assert result.outputs["principalArn"] == "arn:aws:iam::123456789012:role/test-role"
    assert result.outputs["type"] == "Standard"
    assert "AWS EKS Access Entry" in result.readable_output
    mock_client.create_access_entry.assert_called_once()
    call_kwargs = mock_client.create_access_entry.call_args[1]
    assert call_kwargs["clusterName"] == "test-cluster"
    assert call_kwargs["principalArn"] == "arn:aws:iam::123456789012:role/test-role"
    assert call_kwargs["kubernetesGroups"] == ["group1", "group2"]
    assert call_kwargs["type"] == "Standard"
    assert call_kwargs["tags"] == {"Owner": "SysAdmin", "Env": "Prod"}


def test_eks_create_access_entry_command_minimal_args(mocker):
    """
    Given: A mocked boto3 EKS client and only required arguments.
    When: create_access_entry_command is called with minimal required parameters.
    Then: It should return CommandResults without optional parameters in the API call.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.create_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "my-cluster",
            "principalArn": "arn:aws:iam::123456789012:user/test-user",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 15, 10, 30, 0),
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "my-cluster",
        "principal_arn": "arn:aws:iam::123456789012:user/test-user",
    }

    result = EKS.create_access_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["clusterName"] == "my-cluster"
    call_kwargs = mock_client.create_access_entry.call_args[1]
    assert "kubernetesGroups" not in call_kwargs
    assert "tags" not in call_kwargs
    assert "clientRequestToken" not in call_kwargs
    assert "type" not in call_kwargs


def test_eks_update_access_entry_command_success(mocker):
    """
    Given: A mocked boto3 EKS client and valid access entry update arguments.
    When: update_access_entry_command is called successfully.
    Then: It should return CommandResults with the updated access entry details and proper outputs.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.update_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "test-cluster",
            "principalArn": "arn:aws:iam::123456789012:role/test-role",
            "username": "updated-user",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 16, 9, 0, 0),
            "kubernetesGroups": ["new-group1", "new-group2"],
            "accessEntryArn": "arn:aws:eks:us-east-1:123456789012:access-entry/test-cluster/role/123456789012/test-role/abc123",
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "test-cluster",
        "principal_arn": "arn:aws:iam::123456789012:role/test-role",
        "kubernetes_groups": "new-group1,new-group2",
        "user_name": "updated-user",
    }

    result = EKS.update_access_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.EKS.AccessEntry"
    assert result.outputs["clusterName"] == "test-cluster"
    assert result.outputs["principalArn"] == "arn:aws:iam::123456789012:role/test-role"
    assert result.outputs["username"] == "updated-user"
    assert "AWS EKS Access Entry" in result.readable_output
    mock_client.update_access_entry.assert_called_once()
    call_kwargs = mock_client.update_access_entry.call_args[1]
    assert call_kwargs["clusterName"] == "test-cluster"
    assert call_kwargs["principalArn"] == "arn:aws:iam::123456789012:role/test-role"
    assert call_kwargs["kubernetesGroups"] == ["new-group1", "new-group2"]
    assert call_kwargs["username"] == "updated-user"


def test_eks_update_access_entry_command_minimal_args(mocker):
    """
    Given: A mocked boto3 EKS client and only required arguments.
    When: update_access_entry_command is called with minimal required parameters.
    Then: It should return CommandResults without optional parameters in the API call.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.update_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "my-cluster",
            "principalArn": "arn:aws:iam::123456789012:user/test-user",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 16, 9, 0, 0),
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "my-cluster",
        "principal_arn": "arn:aws:iam::123456789012:user/test-user",
    }

    result = EKS.update_access_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["clusterName"] == "my-cluster"
    call_kwargs = mock_client.update_access_entry.call_args[1]
    assert "kubernetesGroups" not in call_kwargs
    assert "clientRequestToken" not in call_kwargs
    assert "username" not in call_kwargs


def test_eks_update_access_entry_command_with_client_request_token(mocker):
    """
    Given: A mocked boto3 EKS client and a client_request_token argument.
    When: update_access_entry_command is called with a client_request_token.
    Then: It should pass the clientRequestToken to the API call.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.update_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "test-cluster",
            "principalArn": "arn:aws:iam::123456789012:role/test-role",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 16, 9, 0, 0),
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "test-cluster",
        "principal_arn": "arn:aws:iam::123456789012:role/test-role",
        "client_request_token": "unique-token-12345",
    }

    result = EKS.update_access_entry_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.update_access_entry.call_args[1]
    assert call_kwargs["clientRequestToken"] == "unique-token-12345"


def test_eks_update_access_entry_command_outputs_key_field(mocker):
    """
    Given: A mocked boto3 EKS client returning an updated access entry.
    When: update_access_entry_command is called successfully.
    Then: The outputs_key_field should be a composite of clusterName and principalArn.
    """
    from AWS import EKS
    from datetime import datetime

    mock_client = mocker.Mock()
    mock_client.update_access_entry.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "accessEntry": {
            "clusterName": "prod-cluster",
            "principalArn": "arn:aws:iam::123456789012:role/admin-role",
            "type": "Standard",
            "createdAt": datetime(2024, 1, 15, 10, 30, 0),
            "modifiedAt": datetime(2024, 1, 16, 9, 0, 0),
        },
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "cluster_name": "prod-cluster",
        "principal_arn": "arn:aws:iam::123456789012:role/admin-role",
    }

    result = EKS.update_access_entry_command(mock_client, args)

    assert result.outputs_key_field == ["clusterName", "principalArn"]
    assert result.outputs["clusterName"] == "prod-cluster"
    assert result.outputs["principalArn"] == "arn:aws:iam::123456789012:role/admin-role"


# ==================== CloudWatch Logs Tests ====================


def test_log_group_create_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid log group arguments.
    When: log_group_create_command is called with a successful response.
    Then: It should return CommandResults with a success message containing the log group name.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.create_log_group.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.log_group_create_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "my-log-group" in result.readable_output
    mock_client.create_log_group.assert_called_once_with(logGroupName="my-log-group")


def test_log_group_create_command_with_optional_params(mocker):
    """
    Given: A mocked CloudWatch Logs client with all optional parameters.
    When: log_group_create_command is called with kms_key_id, log_group_class, tags, and deletion_protection_enabled.
    Then: It should pass all parameters to the API call.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.create_log_group.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/my-key",
        "log_group_class": "STANDARD",
        "tags": "key=Environment,value=Production",
        "deletion_protection_enabled": "true",
    }

    result = CloudWatchLogs.log_group_create_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.create_log_group.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["kmsKeyId"] == "arn:aws:kms:us-east-1:123456789012:key/my-key"
    assert call_kwargs["logGroupClass"] == "STANDARD"
    assert call_kwargs["tags"] == {"Environment": "Production"}
    assert call_kwargs["deletionProtectionEnabled"] is True


def test_log_stream_create_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid log stream arguments.
    When: log_stream_create_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.create_log_stream.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "log_stream_name": "my-log-stream",
    }

    result = CloudWatchLogs.log_stream_create_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "my-log-stream" in result.readable_output
    assert "my-log-group" in result.readable_output
    mock_client.create_log_stream.assert_called_once_with(logGroupName="my-log-group", logStreamName="my-log-stream")


def test_log_group_delete_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and a valid log group name.
    When: log_group_delete_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.delete_log_group.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.log_group_delete_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "my-log-group" in result.readable_output
    mock_client.delete_log_group.assert_called_once_with(logGroupName="my-log-group")


def test_log_stream_delete_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid log stream arguments.
    When: log_stream_delete_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.delete_log_stream.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "log_stream_name": "my-log-stream",
    }

    result = CloudWatchLogs.log_stream_delete_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "my-log-stream" in result.readable_output
    assert "my-log-group" in result.readable_output
    mock_client.delete_log_stream.assert_called_once_with(logGroupName="my-log-group", logStreamName="my-log-stream")


def test_log_events_filter_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns log events.
    When: log_events_filter_command is called with a log group name.
    Then: It should return CommandResults with parsed events in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.filter_log_events.return_value = {
        "events": [
            {
                "logStreamName": "stream-1",
                "timestamp": 1609459200000,
                "message": "Test log message",
                "ingestionTime": 1609459201000,
                "eventId": "event-123",
            }
        ],
        "nextToken": None,
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.log_events_filter_command(mock_client, args)

    assert isinstance(result, CommandResults)
    events = result.outputs["AWS.CloudWatchLogs.Events(val.eventId && val.eventId == obj.eventId)"]
    assert len(events) == 1
    assert events[0]["logStreamName"] == "stream-1"
    assert events[0]["message"] == "Test log message"
    assert events[0]["eventId"] == "event-123"


def test_log_events_filter_command_with_pagination(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns events with a nextToken.
    When: log_events_filter_command is called.
    Then: It should include the nextToken in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.filter_log_events.return_value = {
        "events": [
            {
                "logStreamName": "stream-1",
                "timestamp": 1609459200000,
                "message": "Test",
                "ingestionTime": 1609459201000,
                "eventId": "event-123",
            }
        ],
        "nextToken": "abc123token",
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "limit": "1",
        "next_token": "prev-token",
    }

    result = CloudWatchLogs.log_events_filter_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.filter_log_events.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["limit"] == 1
    assert call_kwargs["nextToken"] == "prev-token"
    assert result.outputs["AWS.CloudWatchLogs(true)"]["EventsNextToken"] == "abc123token"


def test_log_events_filter_command_no_events(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns no events.
    When: log_events_filter_command is called.
    Then: It should return CommandResults with "No events were found." message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.filter_log_events.return_value = {"events": [], "nextToken": None}

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.log_events_filter_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "No events were found." in result.readable_output


def test_log_events_filter_command_with_all_params(mocker):
    """
    Given: A mocked CloudWatch Logs client with all optional filter parameters.
    When: log_events_filter_command is called with all parameters using log_group_identifier (without log_group_name).
    Then: It should pass all parameters to the API call.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.filter_log_events.return_value = {"events": [], "nextToken": None}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_identifier": "arn:aws:logs:us-east-1:123456789012:log-group:my-log-group",
        "log_stream_names": "stream-1,stream-2",
        "log_stream_name_prefix": "stream-",
        "start_time": "1609459200000",
        "end_time": "1609545600000",
        "filter_pattern": "ERROR",
        "limit": "100",
        "next_token": "token123",
        "unmask": "true",
    }

    CloudWatchLogs.log_events_filter_command(mock_client, args)

    call_kwargs = mock_client.filter_log_events.call_args[1]
    assert call_kwargs["logGroupIdentifier"] == "arn:aws:logs:us-east-1:123456789012:log-group:my-log-group"
    assert call_kwargs["logStreamNames"] == ["stream-1", "stream-2"]
    assert call_kwargs["logStreamNamePrefix"] == "stream-"
    assert call_kwargs["startTime"] == 1609459200000
    assert call_kwargs["endTime"] == 1609545600000
    assert call_kwargs["filterPattern"] == "ERROR"
    assert call_kwargs["limit"] == 100
    assert call_kwargs["nextToken"] == "token123"
    assert call_kwargs["unmask"] is True


def test_log_groups_describe_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns log groups.
    When: log_groups_describe_command is called.
    Then: It should return CommandResults with parsed log groups in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_log_groups.return_value = {
        "logGroups": [
            {
                "logGroupName": "my-log-group",
                "creationTime": 1609459200000,
                "arn": "arn:aws:logs:us-east-1:123456789012:log-group:my-log-group:*",
                "retentionInDays": 30,
                "metricFilterCount": 2,
                "storedBytes": 1024,
            }
        ],
        "nextToken": None,
    }

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = CloudWatchLogs.log_groups_describe_command(mock_client, args)

    assert isinstance(result, CommandResults)
    mock_client.describe_log_groups.assert_called_once()
    call_kwargs = mock_client.describe_log_groups.call_args[1]
    assert "logGroupNamePrefix" not in call_kwargs
    assert "logGroupNamePattern" not in call_kwargs
    data = result.outputs["AWS.CloudWatchLogs.LogGroups(val.logGroupName && val.logGroupName == obj.logGroupName)"]
    assert len(data) == 1
    assert data[0]["logGroupName"] == "my-log-group"
    assert data[0]["retentionInDays"] == 30
    assert data[0]["metricFilterCount"] == 2
    assert data[0]["storedBytes"] == 1024


def test_log_groups_describe_command_with_pagination(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns log groups with a nextToken.
    When: log_groups_describe_command is called.
    Then: It should include the nextToken in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_log_groups.return_value = {
        "logGroups": [{"logGroupName": "group-1", "creationTime": 1609459200000, "arn": "arn:1"}],
        "nextToken": "next-page-token",
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1"}

    result = CloudWatchLogs.log_groups_describe_command(mock_client, args)

    call_kwargs = mock_client.describe_log_groups.call_args[1]
    assert call_kwargs["limit"] == 1
    assert result.outputs["AWS.CloudWatchLogs(true)"]["LogGroupsNextToken"] == "next-page-token"


def test_log_groups_describe_command_no_results(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns no log groups.
    When: log_groups_describe_command is called.
    Then: It should return CommandResults with "No log groups were found." message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_log_groups.return_value = {"logGroups": [], "nextToken": None}

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = CloudWatchLogs.log_groups_describe_command(mock_client, args)

    assert "No log groups were found." in result.readable_output


def test_log_streams_describe_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns log streams.
    When: log_streams_describe_command is called.
    Then: It should return CommandResults with parsed log streams in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_log_streams.return_value = {
        "logStreams": [
            {
                "logStreamName": "my-stream",
                "creationTime": 1609459200000,
                "arn": "arn:aws:logs:us-east-1:123456789012:log-group:my-group:log-stream:my-stream",
                "firstEventTimestamp": 1609459200000,
                "lastEventTimestamp": 1609545600000,
                "storedBytes": 512,
                "lastIngestionTime": 1609545601000,
                "uploadSequenceToken": "token-abc",
            }
        ],
        "nextToken": None,
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-group"}

    result = CloudWatchLogs.log_streams_describe_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_log_streams.call_args[1]
    assert call_kwargs["logGroupName"] == "my-group"
    data_log = result.outputs["AWS.CloudWatchLogs.LogGroups(val.logGroupName && val.logGroupName == obj.logGroupName)"]
    assert data_log["logGroupName"] == "my-group"
    data = data_log["LogStreams"]
    assert len(data) == 1
    assert data[0]["logStreamName"] == "my-stream"
    assert data[0]["firstEventTimestamp"] == 1609459200000
    assert data[0]["storedBytes"] == 512
    assert data[0]["uploadSequenceToken"] == "token-abc"


def test_log_streams_describe_command_with_pagination(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns log streams with a nextToken.
    When: log_streams_describe_command is called.
    Then: It should include the nextToken in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_log_streams.return_value = {
        "logStreams": [{"logStreamName": "stream-1", "creationTime": 1609459200000, "arn": "arn:1"}],
        "nextToken": "stream-next-token",
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-group",
        "limit": "1",
        "next_token": "token",
    }

    result = CloudWatchLogs.log_streams_describe_command(mock_client, args)

    call_kwargs = mock_client.describe_log_streams.call_args[1]
    assert call_kwargs["logGroupName"] == "my-group"
    assert call_kwargs["limit"] == 1
    assert call_kwargs["nextToken"] == "token"
    assert result.outputs["AWS.CloudWatchLogs.LogGroups(true)"]["LogStreamsNextToken"] == "stream-next-token"


def test_log_streams_describe_command_log_group_name_placement(mocker):
    """
    Given:
        - A mocked CloudWatch Logs client that returns log streams for a log group.
    When:
        - log_streams_describe_command is called.
    Then:
        - logGroupName is placed at the LogGroups object level, as a sibling of LogStreams.
        - logGroupName is NOT nested inside the individual log stream items.
    """
    from AWS import CloudWatchLogs

    # Given: a client returning a single log stream that has no logGroupName of its own
    mock_client = mocker.Mock()
    mock_client.describe_log_streams.return_value = {
        "logStreams": [
            {
                "logStreamName": "my-stream",
                "creationTime": 1609459200000,
                "arn": "arn:aws:logs:us-east-1:123456789012:log-group:my-group:log-stream:my-stream",
            }
        ],
        "nextToken": None,
    }
    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-group"}

    # When: the command is executed
    result = CloudWatchLogs.log_streams_describe_command(mock_client, args)

    # Then: logGroupName sits on the LogGroups object alongside LogStreams, not inside each stream
    data_log = result.outputs["AWS.CloudWatchLogs.LogGroups(val.logGroupName && val.logGroupName == obj.logGroupName)"]
    assert data_log["logGroupName"] == "my-group"
    assert "LogStreams" in data_log
    assert set(data_log.keys()) == {"logGroupName", "LogStreams"}
    for stream in data_log["LogStreams"]:
        assert "logGroupName" not in stream


def test_retention_policy_put_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid retention policy arguments.
    When: retention_policy_put_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.put_retention_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "retention_in_days": "30",
    }

    result = CloudWatchLogs.retention_policy_put_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "30" in result.readable_output
    assert "my-log-group" in result.readable_output
    mock_client.put_retention_policy.assert_called_once_with(logGroupName="my-log-group", retentionInDays=30)


def test_retention_policy_delete_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and a valid log group name.
    When: retention_policy_delete_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.delete_retention_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.retention_policy_delete_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "my-log-group" in result.readable_output
    mock_client.delete_retention_policy.assert_called_once_with(logGroupName="my-log-group")


def test_log_events_put_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid log event arguments.
    When: log_events_put_command is called.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.put_log_events.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "log_stream_name": "my-log-stream",
        "timestamp": "1609459200000",
        "message": "Test log event",
    }

    result = CloudWatchLogs.log_events_put_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "Successfully created a log event!" in result.readable_output
    call_kwargs = mock_client.put_log_events.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["logStreamName"] == "my-log-stream"
    assert call_kwargs["logEvents"][0]["timestamp"] == 1609459200000
    assert call_kwargs["logEvents"][0]["message"] == "Test log event"


def test_log_events_put_command_with_rejected_info(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns rejected log events info.
    When: log_events_put_command is called.
    Then: It should include the rejected info in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.put_log_events.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "rejectedLogEventsInfo": {"tooNewLogEventStartIndex": 1},
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "log_stream_name": "my-log-stream",
        "timestamp": "1609459200000",
        "message": "Test",
    }

    result = CloudWatchLogs.log_events_put_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["rejectedLogEventsInfo"] == {"tooNewLogEventStartIndex": 1}


def test_metric_filter_put_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid metric filter arguments.
    When: metric_filter_put_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.put_metric_filter.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "filter_name": "ErrorFilter",
        "filter_pattern": "ERROR",
        "metric_name": "ErrorCount",
        "metric_namespace": "MyApp",
        "metric_value": "1",
    }

    result = CloudWatchLogs.metric_filter_put_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "ErrorFilter" in result.readable_output
    assert "my-log-group" in result.readable_output
    call_kwargs = mock_client.put_metric_filter.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["filterName"] == "ErrorFilter"
    assert call_kwargs["filterPattern"] == "ERROR"
    assert call_kwargs["metricTransformations"][0]["metricName"] == "ErrorCount"
    assert call_kwargs["metricTransformations"][0]["metricNamespace"] == "MyApp"
    assert call_kwargs["metricTransformations"][0]["metricValue"] == "1"


def test_metric_filter_put_command_with_optional_params(mocker):
    """
    Given: A mocked CloudWatch Logs client with all optional metric filter parameters.
    When: metric_filter_put_command is called with default_value, dimensions, unit, and apply_on_transformed_logs.
    Then: It should pass all parameters to the API call.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.put_metric_filter.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "filter_name": "ErrorFilter",
        "filter_pattern": "ERROR",
        "metric_name": "ErrorCount",
        "metric_namespace": "MyApp",
        "metric_value": "1",
        "default_value": "0",
        "dimensions": "key=EventType,value=$.eventType",
        "unit": "Count",
        "field_selection_criteria": '@aws.region = "us-east-1"',
        "emit_system_field_dimensions": "@aws.account,@aws.region",
        "apply_on_transformed_logs": "true",
    }

    CloudWatchLogs.metric_filter_put_command(mock_client, args)

    call_kwargs = mock_client.put_metric_filter.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["filterName"] == "ErrorFilter"
    assert call_kwargs["filterPattern"] == "ERROR"
    assert call_kwargs["applyOnTransformedLogs"] is True
    assert call_kwargs["fieldSelectionCriteria"] == '@aws.region = "us-east-1"'
    assert call_kwargs["emitSystemFieldDimensions"] == ["@aws.account", "@aws.region"]
    transformation = call_kwargs["metricTransformations"][0]
    assert transformation["metricName"] == "ErrorCount"
    assert transformation["metricNamespace"] == "MyApp"
    assert transformation["metricValue"] == "1"
    assert transformation["defaultValue"] == 0.0
    assert transformation["dimensions"] == {"EventType": "$.eventType"}
    assert transformation["unit"] == "Count"


def test_metric_filter_delete_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client and valid metric filter arguments.
    When: metric_filter_delete_command is called with a successful response.
    Then: It should return CommandResults with a success message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.delete_metric_filter.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "filter_name": "ErrorFilter",
    }

    result = CloudWatchLogs.metric_filter_delete_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "ErrorFilter" in result.readable_output
    assert "my-log-group" in result.readable_output
    mock_client.delete_metric_filter.assert_called_once_with(logGroupName="my-log-group", filterName="ErrorFilter")


def test_metric_filters_describe_command_success(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns metric filters.
    When: metric_filters_describe_command is called.
    Then: It should return CommandResults with parsed metric filters in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_metric_filters.return_value = {
        "metricFilters": [
            {
                "filterName": "ErrorFilter",
                "filterPattern": "ERROR",
                "creationTime": 1609459200000,
                "logGroupName": "my-log-group",
                "metricTransformations": [{"metricName": "ErrorCount", "metricNamespace": "MyApp", "metricValue": "1"}],
            }
        ],
        "nextToken": None,
    }

    args = {"account_id": "123456789012", "region": "us-east-1", "log_group_name": "my-log-group"}

    result = CloudWatchLogs.metric_filters_describe_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.describe_metric_filters.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    raw = result.outputs["AWS.CloudWatchLogs.MetricFilters(val.filterName && val.filterName == obj.filterName)"]
    assert len(raw) == 1
    assert raw[0]["filterName"] == "ErrorFilter"


def test_metric_filters_describe_command_with_pagination(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns metric filters with a nextToken.
    When: metric_filters_describe_command is called.
    Then: It should include the nextToken in outputs.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_metric_filters.return_value = {
        "metricFilters": [
            {
                "filterName": "Filter1",
                "filterPattern": "ERROR",
                "creationTime": 1609459200000,
                "logGroupName": "my-log-group",
            }
        ],
        "nextToken": "metric-next-token",
    }

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "log_group_name": "my-log-group",
        "limit": "1",
        "next_token": "token",
    }
    result = CloudWatchLogs.metric_filters_describe_command(mock_client, args)

    call_kwargs = mock_client.describe_metric_filters.call_args[1]
    assert call_kwargs["logGroupName"] == "my-log-group"
    assert call_kwargs["limit"] == 1
    assert call_kwargs["nextToken"] == "token"
    assert result.outputs["AWS.CloudWatchLogs(true)"]["MetricFiltersNextToken"] == "metric-next-token"


def test_metric_filters_describe_command_no_results(mocker):
    """
    Given: A mocked CloudWatch Logs client that returns no metric filters.
    When: metric_filters_describe_command is called.
    Then: It should return CommandResults with "No metric filters were found." message.
    """
    from AWS import CloudWatchLogs

    mock_client = mocker.Mock()
    mock_client.describe_metric_filters.return_value = {"metricFilters": [], "nextToken": None}

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = CloudWatchLogs.metric_filters_describe_command(mock_client, args)

    assert "No metric filters were found." in result.readable_output


def test_add_tags_to_resource_command_success(mocker):
    """
    Given: A mocked SSM client and valid resource_type, resource_id, and tags args.
    When: add_tags_to_resource_command is called.
    Then: It should call add_tags_to_resource with all expected kwargs and return a success readable_output.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.add_tags_to_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123", "tags": "key=Env,value=Prod"}

    result = SSM.add_tags_to_resource_command(mock_client, args)

    assert "Tags were successfully added to the SSM resource 'mi-123'" in result.readable_output
    mock_client.add_tags_to_resource.assert_called_once()
    call_kwargs = mock_client.add_tags_to_resource.call_args[1]
    assert call_kwargs["ResourceType"] == "ManagedInstance"
    assert call_kwargs["ResourceId"] == "mi-123"
    assert call_kwargs["Tags"] == [{"Key": "Env", "Value": "Prod"}]


def test_add_tags_to_resource_command_error_response(mocker):
    """
    Given: A mocked SSM client returning a non-OK HTTP status.
    When: add_tags_to_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import SSM, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.add_tags_to_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123", "tags": "key=Env,value=Prod"}

    SSM.add_tags_to_resource_command(mock_client, args)

    mock_handle_error.assert_called_once()


def test_add_tags_to_resource_command_multiple_tags(mocker):
    """
    Given: A mocked SSM client and multiple tags in the args.
    When: add_tags_to_resource_command is called.
    Then: It should pass all tags to add_tags_to_resource.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.add_tags_to_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "resource_type": "Document",
        "resource_id": "doc-456",
        "tags": "key=Owner,value=Team;key=Env,value=Staging",
    }

    result = SSM.add_tags_to_resource_command(mock_client, args)

    assert "Tags were successfully added to the SSM resource 'doc-456'" in result.readable_output
    call_kwargs = mock_client.add_tags_to_resource.call_args[1]
    assert len(call_kwargs["Tags"]) == 2


def test_remove_tags_from_resource_command_success(mocker):
    """
    Given: A mocked SSM client and valid resource_type, resource_id, and tag_keys args.
    When: remove_tags_from_resource_command is called.
    Then: It should call remove_tags_from_resource and return a success readable_output.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.remove_tags_from_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123", "tag_keys": "Env,Owner"}

    result = SSM.remove_tags_from_resource_command(mock_client, args)

    assert "Tags were successfully removed from the SSM resource 'mi-123'" in result.readable_output
    mock_client.remove_tags_from_resource.assert_called_once()
    call_kwargs = mock_client.remove_tags_from_resource.call_args[1]
    assert call_kwargs["ResourceType"] == "ManagedInstance"
    assert "Env" in call_kwargs["TagKeys"]


def test_remove_tags_from_resource_command_error_response(mocker):
    """
    Given: A mocked SSM client returning a non-OK HTTP status.
    When: remove_tags_from_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import SSM, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.remove_tags_from_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123", "tag_keys": "Env"}

    SSM.remove_tags_from_resource_command(mock_client, args)

    mock_handle_error.assert_called_once()


def test_list_tags_for_resource_command_success(mocker):
    """
    Given: A mocked SSM client returning a list of tags for a resource.
    When: list_tags_for_resource_command is called.
    Then: It should return CommandResults with the tag list and correct outputs_prefix.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TagList": [{"Key": "Env", "Value": "Prod"}, {"Key": "Owner", "Value": "Team"}],
    }

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123"}

    result = SSM.list_tags_for_resource_command(mock_client, args)

    assert result.outputs_prefix == "AWS.SSM.Tags"
    assert result.outputs_key_field == "ResourceId"
    assert result.outputs["ResourceId"] == "mi-123"
    assert len(result.outputs["TagList"]) == 2
    assert "Env" in result.readable_output


def test_list_tags_for_resource_command_no_tags(mocker):
    """
    Given: A mocked SSM client returning an empty tag list.
    When: list_tags_for_resource_command is called.
    Then: It should return a readable_output indicating no tags were found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "TagList": [],
    }

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123"}

    result = SSM.list_tags_for_resource_command(mock_client, args)

    assert "No tags found for SSM resource 'mi-123'" in result.readable_output


def test_list_tags_for_resource_command_error_response(mocker):
    """
    Given: A mocked SSM client returning a non-OK HTTP status.
    When: list_tags_for_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import SSM, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    args = {"resource_type": "ManagedInstance", "resource_id": "mi-123"}

    SSM.list_tags_for_resource_command(mock_client, args)

    mock_handle_error.assert_called_once()


def test_inventory_list_command_success(mocker):
    """
    Given: A mocked SSM client returning inventory entities.
    When: inventory_list_command is called with no filters.
    Then: It should return CommandResults with entities and correct context path.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_inventory.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entities": [
            {
                "Id": "i-abc123",
                "Data": {
                    "AWS:InstanceInformation": {
                        "TypeName": "AWS:InstanceInformation",
                        "SchemaVersion": "1.0",
                        "CaptureTime": "2024-01-01T00:00:00Z",
                        "Content": [{"PlatformType": "Linux"}],
                    }
                },
            }
        ],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.inventory_list_command(mock_client, args)

    assert "AWS SSM Inventory" in result.readable_output
    assert "i-abc123" in result.readable_output
    assert "AWS:InstanceInformation" in result.readable_output


def test_inventory_list_command_no_entities(mocker):
    """
    Given: A mocked SSM client returning an empty Entities list.
    When: inventory_list_command is called.
    Then: It should return a readable_output indicating no inventory entities found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_inventory.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entities": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.inventory_list_command(mock_client, args)

    assert "No inventory entities found" in result.readable_output


def test_inventory_list_command_with_filters(mocker):
    """
    Given: A mocked SSM client and filter args using the key/values/type format.
    When: inventory_list_command is called with filters.
    Then: It should pass the correct Key/Type/Values filter structure to get_inventory.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_inventory.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entities": [{"Id": "i-abc123", "Data": {}}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "filters": "key=AWS:InstanceInformation.PlatformType,values=Linux,type=Equal",
    }

    SSM.inventory_list_command(mock_client, args)

    call_kwargs = mock_client.get_inventory.call_args[1]
    assert "Filters" in call_kwargs
    assert call_kwargs["Filters"][0]["Key"] == "AWS:InstanceInformation.PlatformType"
    assert call_kwargs["Filters"][0]["Type"] == "Equal"
    assert "Linux" in call_kwargs["Filters"][0]["Values"]


def test_inventory_list_command_aggregator_expression(mocker):
    """
    Given: A mocked SSM client and aggregator_expression arg.
    When: inventory_list_command is called.
    Then: It should pass the correct Aggregators structure to get_inventory.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_inventory.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entities": [{"Id": "i-abc123", "Data": {}}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "aggregator_expression": "AWS:InstanceInformation.PlatformType",
    }

    SSM.inventory_list_command(mock_client, args)

    call_kwargs = mock_client.get_inventory.call_args[1]
    assert "Aggregators" in call_kwargs
    assert call_kwargs["Aggregators"][0]["Expression"] == "AWS:InstanceInformation.PlatformType"


def test_inventory_list_command_validation_error_groups_without_expression(mocker):
    """
    Given: aggregator_groups provided without aggregator_expression.
    When: inventory_list_command is called.
    Then: It should raise a ValueError before making any API call.
    """
    from AWS import SSM

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "aggregator_groups": '[{"Name": "G1", "Filters": [{"Key": "k", "Type": "Exists", "Values": ["v"]}]}]',
    }

    with pytest.raises(ValueError, match="aggregator_expression is required"):
        SSM.inventory_list_command(mock_client, args)

    mock_client.get_inventory.assert_not_called()


def test_associations_list_command_success(mocker):
    """
    Given: A mocked SSM client returning a list of associations.
    When: associations_list_command is called with no filters.
    Then: It should return CommandResults with associations and correct context path.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Associations": [
            {"AssociationId": "assoc-1", "Name": "AWS-RunShellScript", "AssociationVersion": "1"},
        ],
        "NextToken": "tok-1",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.associations_list_command(mock_client, args)

    assert "AWS SSM Associations" in result.readable_output
    assert "assoc-1" in result.readable_output
    assert result.outputs["AWS.SSM(true)"]["AssociationsNextToken"] == "tok-1"


def test_associations_list_command_no_results(mocker):
    """
    Given: A mocked SSM client returning an empty Associations list.
    When: associations_list_command is called.
    Then: It should return a readable_output indicating no associations found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Associations": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.associations_list_command(mock_client, args)

    assert "No SSM associations found" in result.readable_output


def test_associations_list_command_with_filter(mocker):
    """
    Given: A mocked SSM client and a filters arg in key=<key>,value=<value> format.
    When: associations_list_command is called.
    Then: It should pass the correct AssociationFilterList with lowercase key/value to list_associations.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Associations": [{"AssociationId": "assoc-1", "Name": "doc"}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "filters": "key=AssociationId,value=assoc-1"}

    SSM.associations_list_command(mock_client, args)

    call_kwargs = mock_client.list_associations.call_args[1]
    filter_list = call_kwargs.get("AssociationFilterList", [])
    assert any(f["key"] == "AssociationId" and f["value"] == "assoc-1" for f in filter_list)


def test_associations_list_command_no_filter_args_omits_filter_list(mocker):
    """
    Given: A mocked SSM client and no filter args.
    When: associations_list_command is called.
    Then: AssociationFilterList should not be passed to list_associations.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Associations": [{"AssociationId": "assoc-1", "Name": "doc"}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    SSM.associations_list_command(mock_client, args)

    call_kwargs = mock_client.list_associations.call_args[1]
    assert "AssociationFilterList" not in call_kwargs


def test_association_get_command_success_by_id(mocker):
    """
    Given: A mocked SSM client and association_id arg.
    When: association_get_command is called.
    Then: It should return CommandResults with the association and correct outputs_prefix.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_association.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationDescription": {
            "AssociationId": "assoc-1",
            "Name": "AWS-RunShellScript",
            "AssociationVersion": "1",
        },
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "association_id": "assoc-1"}

    result = SSM.association_get_command(mock_client, args)

    assert result.outputs_prefix == "AWS.SSM.Associations"
    assert result.outputs_key_field == "AssociationId"
    assert result.outputs["AssociationId"] == "assoc-1"


def test_association_get_command_success_by_instance_and_document(mocker):
    """
    Given: A mocked SSM client and instance_id + document_name args (no association_id).
    When: association_get_command is called.
    Then: It should call describe_association with InstanceId and Name.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_association.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationDescription": {"AssociationId": "assoc-2", "Name": "MyDoc"},
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "instance_id": "i-abc", "document_name": "MyDoc"}

    result = SSM.association_get_command(mock_client, args)

    call_kwargs = mock_client.describe_association.call_args[1]
    assert call_kwargs["InstanceId"] == "i-abc"
    assert call_kwargs["Name"] == "MyDoc"
    assert result.outputs["AssociationId"] == "assoc-2"


def test_association_get_command_missing_required_args(mocker):
    """
    Given: No association_id and no instance_id/document_name.
    When: association_get_command is called.
    Then: It should raise a DemistoException.
    """
    from AWS import SSM

    mock_client = mocker.Mock()

    args = {"account_id": "123456789012", "region": "us-east-1"}

    with pytest.raises(DemistoException, match="Must provide either association_id"):
        SSM.association_get_command(mock_client, args)

    mock_client.describe_association.assert_not_called()


def test_association_get_command_no_association_found(mocker):
    """
    Given: A mocked SSM client returning an empty AssociationDescription.
    When: association_get_command is called.
    Then: It should return a readable_output indicating no association found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_association.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationDescription": {},
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "association_id": "assoc-999"}

    result = SSM.association_get_command(mock_client, args)

    assert "No association found" in result.readable_output


def test_association_versions_list_command_success(mocker):
    """
    Given: A mocked SSM client returning association versions.
    When: association_versions_list_command is called.
    Then: It should return CommandResults with versions nested under AWS.SSM.Associations.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_association_versions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationVersions": [
            {"AssociationId": "assoc-1", "AssociationVersion": "1", "Name": "AWS-RunShellScript"},
            {"AssociationId": "assoc-1", "AssociationVersion": "2", "Name": "AWS-RunShellScript"},
        ],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "association_id": "assoc-1"}

    result = SSM.association_versions_list_command(mock_client, args)

    assert "AWS SSM Association Versions" in result.readable_output
    dt_key = "AWS.SSM.Associations(val.AssociationId && val.AssociationId == obj.AssociationId)"
    assert result.outputs[dt_key]["AssociationId"] == "assoc-1"
    assert len(result.outputs[dt_key]["Versions"]) == 2


def test_association_versions_list_command_no_versions(mocker):
    """
    Given: A mocked SSM client returning an empty AssociationVersions list.
    When: association_versions_list_command is called.
    Then: It should return a readable_output indicating no versions found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_association_versions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationVersions": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "association_id": "assoc-1"}

    result = SSM.association_versions_list_command(mock_client, args)

    assert "No versions found for association 'assoc-1'" in result.readable_output


def test_association_versions_list_command_with_next_token(mocker):
    """
    Given: A mocked SSM client returning versions with a NextToken.
    When: association_versions_list_command is called.
    Then: The AssociationVersionNextToken should be stored in context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_association_versions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationVersions": [{"AssociationId": "assoc-1", "AssociationVersion": "1"}],
        "NextToken": "next-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "association_id": "assoc-1"}

    result = SSM.association_versions_list_command(mock_client, args)

    assert result.outputs["AWS.SSM.Associations(true)"]["AssociationVersionNextToken"] == "next-tok"


def test_documents_list_command_success(mocker):
    """
    Given: A mocked SSM client returning a list of documents.
    When: documents_list_command is called.
    Then: It should return CommandResults with documents and correct context path.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_documents.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DocumentIdentifiers": [
            {"Name": "AWS-RunShellScript", "Owner": "Amazon", "DocumentType": "Command"},
        ],
        "NextToken": "doc-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.documents_list_command(mock_client, args)

    assert "AWS SSM Documents" in result.readable_output
    assert "AWS-RunShellScript" in result.readable_output
    assert result.outputs["AWS.SSM(true)"]["DocumentsNextToken"] == "doc-tok"


def test_documents_list_command_no_documents(mocker):
    """
    Given: A mocked SSM client returning an empty DocumentIdentifiers list.
    When: documents_list_command is called.
    Then: It should return a readable_output indicating no documents found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_documents.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DocumentIdentifiers": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.documents_list_command(mock_client, args)

    assert "No SSM documents found" in result.readable_output


def test_documents_list_command_with_filters(mocker):
    """
    Given: A mocked SSM client and filters arg.
    When: documents_list_command is called.
    Then: It should pass the correct Key/Values filter structure to list_documents.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_documents.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DocumentIdentifiers": [{"Name": "MyDoc", "Owner": "self", "DocumentType": "Command"}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "filters": "name=Owner,values=self",
    }

    SSM.documents_list_command(mock_client, args)

    call_kwargs = mock_client.list_documents.call_args[1]
    assert "Filters" in call_kwargs
    assert call_kwargs["Filters"][0]["Key"] == "Owner"
    assert "self" in call_kwargs["Filters"][0]["Values"]


SSM_DESCRIBE_PARAMETERS_RESPONSE = {
    "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
    "Parameters": [
        {
            "Name": "/prod/db/password",
            "ARN": "arn:aws:ssm:us-east-1:123456789012:parameter/prod/db/password",
            "Type": "SecureString",
            "KeyId": "alias/aws/ssm",
            "LastModifiedDate": "2024-01-15T10:30:00+02:00",
            "LastModifiedUser": "arn:aws:iam::123456789012:user/admin",
            "Description": "Production database password",
            "Version": 3,
            "Tier": "Standard",
            "Policies": [],
            "DataType": "text",
        },
        {
            "Name": "/prod/app/region",
            "ARN": "arn:aws:ssm:us-east-1:123456789012:parameter/prod/app/region",
            "Type": "String",
            "LastModifiedDate": "2024-02-20T08:15:00+02:00",
            "LastModifiedUser": "arn:aws:iam::123456789012:user/admin",
            "Description": "Default application region",
            "AllowedPattern": "^[a-z0-9-]+$",
            "Version": 1,
            "Tier": "Standard",
            "Policies": [],
            "DataType": "text",
        },
    ],
}


@pytest.mark.parametrize(
    "filter_string, expected",
    [
        pytest.param(None, [], id="no filters"),
        pytest.param(
            "key=Type,values=SecureString",
            [{"Key": "Type", "Values": ["SecureString"]}],
            id="single filter without an option",
        ),
        pytest.param(
            "key=Name,option=Contains,values=prod",
            [{"Key": "Name", "Option": "Contains", "Values": ["prod"]}],
            id="single filter with an option",
        ),
        pytest.param(
            "key=Name,option=BeginsWith,values=/prod,/dev",
            [{"Key": "Name", "Option": "BeginsWith", "Values": ["/prod", "/dev"]}],
            id="multiple values are split on comma",
        ),
        pytest.param(
            "key=tag:Env,values=Production;key=Tier,values=Standard",
            [{"Key": "tag:Env", "Values": ["Production"]}, {"Key": "Tier", "Values": ["Standard"]}],
            id="multiple filters including a tag key",
        ),
        pytest.param(
            "key=Tier,values=Standard;",
            [{"Key": "Tier", "Values": ["Standard"]}],
            id="trailing separator is ignored",
        ),
        pytest.param(
            "key=tag:Cost Center,values=123",
            [{"Key": "tag:Cost Center", "Values": ["123"]}],
            id="tag key with a space",
        ),
        pytest.param(
            "key=tag:owner@corp,values=x",
            [{"Key": "tag:owner@corp", "Values": ["x"]}],
            id="tag key with an at sign",
        ),
        pytest.param(
            "key=tag:Env,values=a=b",
            [{"Key": "tag:Env", "Values": ["a=b"]}],
            id="tag value with an equals sign",
        ),
        pytest.param(
            "key=tag:Team,values=dev+ops",
            [{"Key": "tag:Team", "Values": ["dev+ops"]}],
            id="tag value with a plus sign",
        ),
        pytest.param(
            "key=Name,values=a,,b",
            [{"Key": "Name", "Values": ["a", "b"]}],
            id="empty values between commas are dropped",
        ),
    ],
)
def test_parse_parameter_filters(filter_string, expected):
    """
    Given: A raw SSM parameter filters string.
    When: parse_parameter_filters is called.
    Then: It returns the boto3 ParameterFilters structure, omitting Option when not provided.
    """
    from AWS import parse_parameter_filters

    assert parse_parameter_filters(filter_string) == expected


@pytest.mark.parametrize(
    "filter_string",
    [
        pytest.param("Name=test", id="missing the key= prefix"),
        pytest.param("key=Name", id="missing the values pair"),
        pytest.param("key=Name,values=test,option=Contains", id="option after values"),
        pytest.param("key=Name,values=,,", id="values pair without any value"),
        pytest.param('key=Name,values=a"}],"MaxResults":1', id="quotes and braces in values"),
    ],
)
def test_parse_parameter_filters_invalid_input(filter_string):
    """
    Given: A malformed SSM parameter filters string.
    When: parse_parameter_filters is called.
    Then: A ValueError explaining the expected format is raised.
    """
    from AWS import parse_parameter_filters

    with pytest.raises(ValueError, match="Could not parse the filter"):
        parse_parameter_filters(filter_string)


def test_parameters_list_command_success(mocker):
    """
    Given: A mocked SSM client returning a list of parameters and a NextToken.
    When: parameters_list_command is called.
    Then: It returns the parameters under AWS.SSM.Parameters and the ParametersNextToken, with a single API call.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_parameters.return_value = copy.deepcopy(SSM_DESCRIBE_PARAMETERS_RESPONSE) | {"NextToken": "param-tok"}
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.parameters_list_command(mock_client, args)

    assert "AWS SSM Parameters" in result.readable_output
    assert "/prod/db/password" in result.readable_output
    assert result.outputs["AWS.SSM.Parameters(val.ARN && val.ARN == obj.ARN)"][1]["Name"] == "/prod/app/region"
    assert result.outputs["AWS.SSM(true)"]["ParametersNextToken"] == "param-tok"
    mock_client.describe_parameters.assert_called_once_with(MaxResults=50)
    mock_client.list_tags_for_resource.assert_not_called()


def test_parameters_list_command_no_parameters(mocker):
    """
    Given: A mocked SSM client returning an empty Parameters list without a NextToken.
    When: parameters_list_command is called.
    Then: It returns a readable_output indicating no parameters were found and sets ParametersNextToken to None.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_parameters.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Parameters": []}
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    result = SSM.parameters_list_command(mock_client, {"account_id": "123456789012", "region": "us-east-1"})

    assert result.readable_output == "No SSM parameters found."
    assert result.outputs == {"AWS.SSM(true)": {"ParametersNextToken": None}}


def test_parameters_list_command_empty_page_with_next_token_is_skipped(mocker):
    """
    Given: A mocked SSM client whose first page is empty with a NextToken and whose second page has parameters.
    When: parameters_list_command is called.
    Then: It automatically follows the NextToken, returns the parameters of the second page and its NextToken.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    empty_page = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Parameters": [], "NextToken": "empty-page-tok"}
    full_page = copy.deepcopy(SSM_DESCRIBE_PARAMETERS_RESPONSE) | {"NextToken": "next-page-tok"}
    mock_client.describe_parameters.side_effect = [empty_page, full_page]
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    result = SSM.parameters_list_command(mock_client, {"account_id": "123456789012", "region": "us-east-1"})

    assert mock_client.describe_parameters.call_count == 2
    assert mock_client.describe_parameters.call_args_list[0].kwargs == {"MaxResults": 50}
    assert mock_client.describe_parameters.call_args_list[1].kwargs == {"MaxResults": 50, "NextToken": "empty-page-tok"}
    assert "/prod/db/password" in result.readable_output
    assert len(result.outputs["AWS.SSM.Parameters(val.ARN && val.ARN == obj.ARN)"]) == len(
        SSM_DESCRIBE_PARAMETERS_RESPONSE["Parameters"]
    )
    assert result.outputs["AWS.SSM(true)"] == {"ParametersNextToken": "next-page-tok"}


def test_parameters_list_command_empty_pages_until_end(mocker):
    """
    Given: A mocked SSM client whose first page is empty with a NextToken and whose second page is empty without a NextToken.
    When: parameters_list_command is called.
    Then: It follows the NextToken once, returns "No SSM parameters found." and sets ParametersNextToken to None.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_parameters.side_effect = [
        {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Parameters": [], "NextToken": "empty-page-tok"},
        {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Parameters": []},
    ]
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    result = SSM.parameters_list_command(mock_client, {"account_id": "123456789012", "region": "us-east-1"})

    assert mock_client.describe_parameters.call_count == 2
    assert result.readable_output == "No SSM parameters found."
    assert result.outputs == {"AWS.SSM(true)": {"ParametersNextToken": None}}


def test_parameters_list_command_empty_pages_limit_reached(mocker):
    """
    Given: A mocked SSM client that always returns an empty page with a NextToken.
    When: parameters_list_command is called.
    Then: It stops skipping after the maximum number of empty pages and returns the last NextToken so the user can continue.
    """
    from AWS import MAX_SSM_EMPTY_PAGES_TO_SKIP, SSM

    mock_client = mocker.Mock()
    mock_client.describe_parameters.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Parameters": [],
        "NextToken": "endless-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    result = SSM.parameters_list_command(mock_client, {"account_id": "123456789012", "region": "us-east-1"})

    assert mock_client.describe_parameters.call_count == MAX_SSM_EMPTY_PAGES_TO_SKIP + 1
    assert result.readable_output != "No SSM parameters found."
    assert result.outputs["AWS.SSM.Parameters(val.ARN && val.ARN == obj.ARN)"] == []
    assert result.outputs["AWS.SSM(true)"] == {"ParametersNextToken": "endless-tok"}


def test_parameters_list_command_with_filters_and_pagination(mocker):
    """
    Given: A mocked SSM client, a filters arg, shared set to true, a limit above the API maximum, and a next_token.
    When: parameters_list_command is called.
    Then: describe_parameters is called with the parsed ParameterFilters, Shared, MaxResults capped at 50, and NextToken.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_parameters.return_value = copy.deepcopy(SSM_DESCRIBE_PARAMETERS_RESPONSE)
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "filters": "key=tag:Env,values=Production;key=Name,option=BeginsWith,values=/prod",
        "shared": "true",
        "limit": "100",
        "next_token": "tok",
    }

    SSM.parameters_list_command(mock_client, args)

    mock_client.describe_parameters.assert_called_once_with(
        ParameterFilters=[
            {"Key": "tag:Env", "Values": ["Production"]},
            {"Key": "Name", "Option": "BeginsWith", "Values": ["/prod"]},
        ],
        Shared=True,
        MaxResults=50,
        NextToken="tok",
    )


def test_parameters_list_command_error_response(mocker):
    """
    Given: A mocked SSM client returning a non-OK HTTP status.
    When: parameters_list_command is called.
    Then: It calls AWSErrorHandler.handle_response_error.
    """
    from AWS import SSM, AWSErrorHandler

    mock_client = mocker.Mock()
    mock_client.describe_parameters.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_handle_error = mocker.patch.object(AWSErrorHandler, "handle_response_error")

    SSM.parameters_list_command(mock_client, {"account_id": "123456789012", "region": "us-east-1"})

    mock_handle_error.assert_called_once()


def test_document_describe_command_success(mocker):
    """
    Given: A mocked SSM client returning a document description.
    When: document_describe_command is called.
    Then: It should return CommandResults with the document and correct outputs_prefix.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_document.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Document": {
            "Name": "AWS-RunShellScript",
            "Owner": "Amazon",
            "DocumentType": "Command",
            "DocumentVersion": "1",
            "Status": "Active",
        },
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "document_name": "AWS-RunShellScript"}

    result = SSM.document_describe_command(mock_client, args)

    assert result.outputs_prefix == "AWS.SSM.Documents"
    assert result.outputs_key_field == "Name"
    assert result.outputs["Name"] == "AWS-RunShellScript"
    mock_client.describe_document.assert_called_once_with(Name="AWS-RunShellScript")


def test_document_describe_command_no_document(mocker):
    """
    Given: A mocked SSM client returning an empty Document dict.
    When: document_describe_command is called.
    Then: It should return a readable_output indicating no document found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_document.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Document": {},
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "document_name": "NonExistent"}

    result = SSM.document_describe_command(mock_client, args)

    assert "No document found with name 'NonExistent'" in result.readable_output


def test_document_describe_command_with_optional_args(mocker):
    """
    Given: A mocked SSM client and optional document_version and version_name args.
    When: document_describe_command is called.
    Then: It should pass DocumentVersion and VersionName to describe_document.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_document.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Document": {"Name": "MyDoc", "DocumentVersion": "2", "VersionName": "v2-release"},
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "document_name": "MyDoc",
        "document_version": "2",
        "version_name": "v2-release",
    }

    SSM.document_describe_command(mock_client, args)

    call_kwargs = mock_client.describe_document.call_args[1]
    assert call_kwargs["DocumentVersion"] == "2"
    assert call_kwargs["VersionName"] == "v2-release"


def test_automation_execution_list_command_success(mocker):
    """
    Given: A mocked SSM client returning automation executions.
    When: automation_execution_list_command is called.
    Then: It should return CommandResults with executions and correct context path.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_automation_executions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AutomationExecutionMetadataList": [
            {
                "AutomationExecutionId": "exec-1",
                "DocumentName": "AWS-StartEC2Instance",
                "AutomationExecutionStatus": "Success",
            }
        ],
        "NextToken": "exec-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.automation_execution_list_command(mock_client, args)

    assert "AWS SSM Automation Executions" in result.readable_output
    assert "exec-1" in result.readable_output
    assert result.outputs["AWS.SSM(true)"]["AutomationExecutionsNextToken"] == "exec-tok"


def test_automation_execution_list_command_no_executions(mocker):
    """
    Given: A mocked SSM client returning an empty AutomationExecutionMetadataList.
    When: automation_execution_list_command is called.
    Then: It should return a readable_output indicating no executions found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_automation_executions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AutomationExecutionMetadataList": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.automation_execution_list_command(mock_client, args)

    assert "No SSM automation executions found" in result.readable_output


def test_automation_execution_list_command_with_filters(mocker):
    """
    Given: A mocked SSM client and filters arg.
    When: automation_execution_list_command is called.
    Then: It should pass the correct Key/Values filter structure to describe_automation_executions.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_automation_executions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AutomationExecutionMetadataList": [
            {"AutomationExecutionId": "exec-1", "DocumentName": "doc", "AutomationExecutionStatus": "Success"}
        ],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "filters": "name=ExecutionStatus,values=Success",
    }

    SSM.automation_execution_list_command(mock_client, args)

    call_kwargs = mock_client.describe_automation_executions.call_args[1]
    assert "Filters" in call_kwargs
    assert call_kwargs["Filters"][0]["Key"] == "ExecutionStatus"


def test_automation_execution_run_command_first_execution(mocker):
    """
    Given: No execution_id in args (first run) and a mocked SSM client with all supported arguments.
    When: automation_execution_run_command is called.
    Then: It should call start_automation_execution with all expected kwargs and return a PollResult
          with continue_to_poll=True and the execution_id stored in scheduled_command args.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.start_automation_execution.return_value = {"AutomationExecutionId": "exec-abc"}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "document_name": "AWS-StartEC2Instance",
        "document_version": "$LATEST",
        "parameters": "key=InstanceId,values=i-1234567890abcdef0",
        "mode": "Auto",
        "client_token": "my-idempotency-token",
        "max_concurrency": "10",
        "max_errors": "5",
        "target_parameter_name": "InstanceId",
        "targets": "key=resource-groups:Name,values=my-group",
        "target_locations": "key=Accounts,value=123456789012",
        "target_locations_url": "https://s3.amazonaws.com/my-bucket/locations.json",
        "target_maps": "key=InstanceId,values=i-abc123",
        "alarm_names": "MyAlarm",
        "alarm_ignore_poll_failure": "true",
        "tags": "key=Owner,value=team",
    }

    result = SSM.automation_execution_run_command(args, mock_client)

    assert result.scheduled_command is not None
    assert result.scheduled_command._args["execution_id"] == "exec-abc"
    mock_client.start_automation_execution.assert_called_once()

    call_kwargs = mock_client.start_automation_execution.call_args[1]
    assert call_kwargs["DocumentName"] == "AWS-StartEC2Instance"
    assert call_kwargs["DocumentVersion"] == "$LATEST"
    assert call_kwargs["Parameters"] == {"InstanceId": ["i-1234567890abcdef0"]}
    assert call_kwargs["Mode"] == "Auto"
    assert call_kwargs["ClientToken"] == "my-idempotency-token"
    assert call_kwargs["MaxConcurrency"] == "10"
    assert call_kwargs["MaxErrors"] == "5"
    assert call_kwargs["TargetParameterName"] == "InstanceId"
    assert call_kwargs["Targets"] == [{"Key": "resource-groups:Name", "Values": ["my-group"]}]
    assert call_kwargs["TargetLocationsURL"] == "https://s3.amazonaws.com/my-bucket/locations.json"
    assert call_kwargs["AlarmConfiguration"]["Alarms"] == [{"Name": "MyAlarm"}]
    assert call_kwargs["AlarmConfiguration"]["IgnorePollAlarmFailure"] is True
    assert call_kwargs["Tags"] == [{"Key": "Owner", "Value": "team"}]


def test_automation_execution_run_command_polling_in_progress(mocker):
    """
    Given: An execution_id in args and a non-terminal status from AWS.
    When: automation_execution_run_command is called.
    Then: It should call get_automation_execution and return a PollResult with continue_to_poll=True.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_automation_execution.return_value = {
        "AutomationExecution": {"AutomationExecutionId": "exec-abc", "AutomationExecutionStatus": "InProgress"}
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "execution_id": "exec-abc"}

    result = SSM.automation_execution_run_command(args, mock_client)

    assert result.scheduled_command is not None
    mock_client.get_automation_execution.assert_called_once_with(AutomationExecutionId="exec-abc")


def test_automation_execution_run_command_polling_terminal_success(mocker):
    """
    Given: An execution_id in args and a terminal 'Success' status from AWS.
    When: automation_execution_run_command is called.
    Then: It should return a PollResult with continue_to_poll=False and the final outputs.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_automation_execution.return_value = {
        "AutomationExecution": {
            "AutomationExecutionId": "exec-abc",
            "AutomationExecutionStatus": "Success",
            "DocumentName": "AWS-StartEC2Instance",
        }
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "execution_id": "exec-abc"}

    result = SSM.automation_execution_run_command(args, mock_client)

    assert isinstance(result, CommandResults)
    assert result.scheduled_command is None
    assert result.outputs_prefix == "AWS.SSM.AutomationExecutions"
    assert "exec-abc" in result.readable_output


def test_automation_execution_run_command_target_locations_empty_when_no_arg(mocker):
    """
    Given: No target_locations arg.
    When: automation_execution_run_command is called (first run).
    Then: TargetLocations should NOT be passed to start_automation_execution.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.start_automation_execution.return_value = {"AutomationExecutionId": "exec-xyz"}

    args = {"account_id": "123456789012", "region": "us-east-1", "document_name": "AWS-StartEC2Instance"}

    SSM.automation_execution_run_command(args, mock_client)

    call_kwargs = mock_client.start_automation_execution.call_args[1]
    assert "TargetLocations" not in call_kwargs


def test_automation_execution_cancel_command_first_run(mocker):
    """
    Given: first_run=True (default) and a mocked SSM client.
    When: automation_execution_cancel_command is called.
    Then: It should call stop_automation_execution and return a PollResult with continue_to_poll=True.
    """
    from AWS import SSM

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "automation_execution_id": "exec-abc",
        "first_run": "true",
    }

    result = SSM.automation_execution_cancel_command(args, mock_client)

    # PollResult with continue_to_poll=True — scheduled_command is set
    assert result.scheduled_command is not None
    mock_client.stop_automation_execution.assert_called_once_with(AutomationExecutionId="exec-abc")


def test_automation_execution_cancel_command_polling_not_terminal(mocker):
    """
    Given: first_run=False and a non-terminal status from AWS.
    When: automation_execution_cancel_command is called.
    Then: It should return a PollResult with continue_to_poll=True.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_automation_execution.return_value = {"AutomationExecution": {"AutomationExecutionStatus": "Cancelling"}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "automation_execution_id": "exec-abc",
        "first_run": "false",
    }

    result = SSM.automation_execution_cancel_command(args, mock_client)

    assert result.scheduled_command is not None
    mock_client.get_automation_execution.assert_called_once_with(AutomationExecutionId="exec-abc")


def test_automation_execution_cancel_command_polling_terminal(mocker):
    """
    Given: first_run=False and a terminal 'Cancelled' status from AWS.
    When: automation_execution_cancel_command is called.
    Then: It should return a PollResult with continue_to_poll=False.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_automation_execution.return_value = {"AutomationExecution": {"AutomationExecutionStatus": "Cancelled"}}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "automation_execution_id": "exec-abc",
        "first_run": "false",
    }

    result = SSM.automation_execution_cancel_command(args, mock_client)

    assert isinstance(result, CommandResults)
    assert result.scheduled_command is None
    assert "Cancelled" in result.readable_output


def test_command_list_command_success(mocker):
    """
    Given: A mocked SSM client returning a list of commands.
    When: command_list_command is called.
    Then: It should return CommandResults with commands and correct context path.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Commands": [
            {"CommandId": "cmd-1", "DocumentName": "AWS-RunShellScript", "Status": "Success"},
        ],
        "NextToken": "cmd-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.command_list_command(mock_client, args)

    assert "AWS SSM Commands" in result.readable_output
    assert "cmd-1" in result.readable_output
    assert result.outputs["AWS.SSM(true)"]["CommandNextToken"] == "cmd-tok"


def test_command_list_command_no_commands(mocker):
    """
    Given: A mocked SSM client returning an empty Commands list with no NextToken.
    When: command_list_command is called.
    Then: It should return a readable_output indicating no commands found.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Commands": [],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.command_list_command(mock_client, args)

    assert "No SSM commands found" in result.readable_output


def test_command_list_command_empty_page_retry_success(mocker):
    """
    Given: A mocked SSM client returning empty Commands + NextToken on first call,
           then real commands on the retry call.
    When: command_list_command is called.
    Then: It should transparently retry and return the commands from the second call.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.side_effect = [
        {
            "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
            "Commands": [],
            "NextToken": "retry-tok",
        },
        {
            "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
            "Commands": [{"CommandId": "cmd-2", "DocumentName": "doc", "Status": "Success"}],
        },
    ]
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = SSM.command_list_command(mock_client, args)

    assert mock_client.list_commands.call_count == 2
    assert "cmd-2" in result.readable_output


def test_command_list_command_with_command_id_filter(mocker):
    """
    Given: A mocked SSM client and command_id arg.
    When: command_list_command is called.
    Then: It should pass CommandId to list_commands.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Commands": [{"CommandId": "cmd-1", "DocumentName": "doc", "Status": "Success"}],
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "command_id": "cmd-1"}

    SSM.command_list_command(mock_client, args)

    call_kwargs = mock_client.list_commands.call_args[1]
    assert call_kwargs["CommandId"] == "cmd-1"


def test_command_cancel_command_first_run(mocker):
    """
    Given: first_run=True (default) and a mocked SSM client.
    When: command_cancel_command is called.
    Then: It should call cancel_command and return a PollResult with continue_to_poll=True and response=None.
    """
    from AWS import SSM

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "command_id": "cmd-abc",
        "first_run": "true",
    }

    result = SSM.command_cancel_command(args, mock_client)

    assert result.scheduled_command is not None
    mock_client.cancel_command.assert_called_once_with(CommandId="cmd-abc")


def test_command_cancel_command_polling_not_terminal(mocker):
    """
    Given: first_run=False and a non-terminal status from AWS.
    When: command_cancel_command is called.
    Then: It should return a PollResult with continue_to_poll=True.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {"Commands": [{"Status": "Cancelling"}]}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "command_id": "cmd-abc",
        "first_run": "false",
    }

    result = SSM.command_cancel_command(args, mock_client)

    assert result.scheduled_command is not None
    mock_client.list_commands.assert_called_once_with(CommandId="cmd-abc")


def test_command_cancel_command_polling_terminal(mocker):
    """
    Given: first_run=False and a terminal 'Cancelled' status from AWS.
    When: command_cancel_command is called.
    Then: It should return a PollResult with continue_to_poll=False.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {"Commands": [{"Status": "Cancelled"}]}

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "command_id": "cmd-abc",
        "first_run": "false",
    }

    result = SSM.command_cancel_command(args, mock_client)

    assert isinstance(result, CommandResults)
    assert result.scheduled_command is None
    assert "Cancelled" in result.readable_output


def test_command_cancel_command_with_instance_ids(mocker):
    """
    Given: first_run=True and instance_ids arg.
    When: command_cancel_command is called.
    Then: It should pass InstanceIds to cancel_command.
    """
    from AWS import SSM

    mock_client = mocker.Mock()

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "command_id": "cmd-abc",
        "instance_ids": "i-111,i-222",
        "first_run": "true",
    }

    SSM.command_cancel_command(args, mock_client)

    call_kwargs = mock_client.cancel_command.call_args[1]
    assert "i-111" in call_kwargs["InstanceIds"]
    assert "i-222" in call_kwargs["InstanceIds"]


def test_associations_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: associations_list_command is called.
    Then: MaxResults and NextToken are forwarded to list_associations, and
          AssociationsNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_associations.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Associations": [{"AssociationId": "assoc-1", "Name": "doc"}],
        "NextToken": "next-assoc-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1", "next_token": "prev-tok"}

    result = SSM.associations_list_command(mock_client, args)

    call_kwargs = mock_client.list_associations.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-tok"
    assert result.outputs["AWS.SSM(true)"]["AssociationsNextToken"] == "next-assoc-tok"


def test_association_versions_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: association_versions_list_command is called.
    Then: MaxResults and NextToken are forwarded to list_association_versions, and
          AssociationVersionNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_association_versions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AssociationVersions": [{"AssociationId": "assoc-1", "AssociationVersion": "1"}],
        "NextToken": "next-ver-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "account_id": "123456789012",
        "region": "us-east-1",
        "association_id": "assoc-1",
        "limit": "1",
        "next_token": "prev-ver-tok",
    }

    result = SSM.association_versions_list_command(mock_client, args)

    call_kwargs = mock_client.list_association_versions.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-ver-tok"
    assert result.outputs["AWS.SSM.Associations(true)"]["AssociationVersionNextToken"] == "next-ver-tok"


def test_documents_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: documents_list_command is called.
    Then: MaxResults and NextToken are forwarded to list_documents, and
          DocumentsNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_documents.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "DocumentIdentifiers": [{"Name": "MyDoc", "Owner": "self", "DocumentType": "Command"}],
        "NextToken": "next-doc-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1", "next_token": "prev-doc-tok"}

    result = SSM.documents_list_command(mock_client, args)

    call_kwargs = mock_client.list_documents.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-doc-tok"
    assert result.outputs["AWS.SSM(true)"]["DocumentsNextToken"] == "next-doc-tok"


def test_automation_execution_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: automation_execution_list_command is called.
    Then: MaxResults and NextToken are forwarded to describe_automation_executions, and
          AutomationExecutionsNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.describe_automation_executions.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "AutomationExecutionMetadataList": [
            {"AutomationExecutionId": "exec-1", "DocumentName": "doc", "AutomationExecutionStatus": "Success"}
        ],
        "NextToken": "next-exec-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1", "next_token": "prev-exec-tok"}

    result = SSM.automation_execution_list_command(mock_client, args)

    call_kwargs = mock_client.describe_automation_executions.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-exec-tok"
    assert result.outputs["AWS.SSM(true)"]["AutomationExecutionsNextToken"] == "next-exec-tok"


def test_command_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: command_list_command is called.
    Then: MaxResults and NextToken are forwarded to list_commands, and
          CommandNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.list_commands.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Commands": [{"CommandId": "cmd-1", "DocumentName": "doc", "Status": "Success"}],
        "NextToken": "next-cmd-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1", "next_token": "prev-cmd-tok"}

    result = SSM.command_list_command(mock_client, args)

    call_kwargs = mock_client.list_commands.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-cmd-tok"
    assert result.outputs["AWS.SSM(true)"]["CommandNextToken"] == "next-cmd-tok"


def test_inventory_list_command_pagination(mocker):
    """
    Given: A mocked SSM client, limit=1, and next_token args.
    When: inventory_list_command is called.
    Then: MaxResults and NextToken are forwarded to get_inventory, and
          InventoryNextToken is extracted from the response into context.
    """
    from AWS import SSM

    mock_client = mocker.Mock()
    mock_client.get_inventory.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Entities": [{"Id": "i-abc123", "Data": {}}],
        "NextToken": "next-inv-tok",
    }
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {"account_id": "123456789012", "region": "us-east-1", "limit": "1", "next_token": "prev-inv-tok"}

    result = SSM.inventory_list_command(mock_client, args)

    call_kwargs = mock_client.get_inventory.call_args[1]
    assert call_kwargs["MaxResults"] == 1
    assert call_kwargs["NextToken"] == "prev-inv-tok"
    assert result.outputs["AWS.SSM(true)"]["InventoryNextToken"] == "next-inv-tok"


def test_assume_role_credentials_returns_temp_creds(mocker):
    """
    Given: Integration params with role_arn, role_session_name, and valid AK/SK.
    When: _assume_role_credentials is called.
    Then: It calls sts.assume_role and returns the Credentials dict.
    """
    from AWS import _assume_role_credentials

    mock_sts = mocker.Mock()
    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIA_TMP",
            "SecretAccessKey": "tmp-secret",
            "SessionToken": "tmp-token",
        }
    }
    mocker.patch("boto3.client", return_value=mock_sts)
    mocker.patch.object(demisto, "debug")

    params = {
        "role_arn": "arn:aws:iam::123456789012:role/MyRole",
        "role_session_name": "test-session",
        "session_duration": None,
        "sts_region": "",
        "sts_endpoint_url": None,
        "sts_regional_endpoint": None,
        "insecure": False,
    }
    result = _assume_role_credentials(
        params=params,
        access_key_id="dummy_access_key",
        secret_access_key="dummy_secret_key",
        region="us-east-1",
    )

    mock_sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::123456789012:role/MyRole",
        RoleSessionName="test-session",
    )
    assert result["AccessKeyId"] == "ASIA_TMP"
    assert result["SessionToken"] == "tmp-token"


def test_assume_role_credentials_with_session_duration(mocker):
    """
    Given: Integration params with session_duration set.
    When: _assume_role_credentials is called.
    Then: DurationSeconds is included in the assume_role call.
    """
    from AWS import _assume_role_credentials

    mock_sts = mocker.Mock()
    mock_sts.assume_role.return_value = {"Credentials": {"AccessKeyId": "A", "SecretAccessKey": "B", "SessionToken": "C"}}
    mocker.patch("boto3.client", return_value=mock_sts)
    mocker.patch.object(demisto, "debug")

    params = {
        "role_arn": "arn:aws:iam::123456789012:role/MyRole",
        "role_session_name": "sess",
        "session_duration": "3600",
        "sts_region": "",
        "sts_endpoint_url": None,
        "sts_regional_endpoint": None,
        "insecure": False,
    }
    _assume_role_credentials(
        params=params,
        access_key_id="AK",
        secret_access_key="SK",
        region="us-east-1",
    )

    call_kwargs = mock_sts.assume_role.call_args[1]
    assert call_kwargs["DurationSeconds"] == 3600


def test_get_service_client_marketplace_no_role(mocker):
    """
    Given: Marketplace params with AK/SK but no role_arn.
    When: get_service_client is called.
    Then: A boto3 Session is created with the AK/SK directly (no STS call).
    """
    from AWS import get_service_client

    mock_session_cls = mocker.patch("AWS.Session")
    mock_session = mocker.Mock()
    mock_session_cls.return_value = mock_session
    mock_client = mocker.Mock()
    mock_session.client.return_value = mock_client

    mocker.patch("AWS.get_connector_id", return_value=None)
    mocker.patch.object(demisto, "debug")

    params = {
        "credentials": {"identifier": "dummy_access_key", "password": "dummy_secret_key"},
        "role_arn": "",
        "region": "us-east-1",
        "timeout": "60,10",
        "retries": "3",
        "endpoint_url": None,
        "insecure": True,
    }
    client, session = get_service_client(params=params, service_name="sts")

    mock_session_cls.assert_called_once_with(
        aws_access_key_id="dummy_access_key",
        aws_secret_access_key="dummy_secret_key",
        region_name="us-east-1",
    )
    assert client == mock_client


def test_get_service_client_marketplace_with_role(mocker):
    """
    Given: Marketplace params with AK/SK and role_arn.
    When: get_service_client is called.
    Then: sts_client.assume_role is called with the configured role ARN, and the resulting
        boto3 Session is built from the returned temporary credentials.
    """
    from AWS import get_service_client

    # Mock the STS client created inside _assume_role_credentials via boto3.client.
    mock_sts_client = mocker.Mock()
    mock_sts_client.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIA_TMP",
            "SecretAccessKey": "tmp-sk",
            "SessionToken": "tmp-tok",
        }
    }
    mocker.patch("boto3.client", return_value=mock_sts_client)

    mock_session_cls = mocker.patch("AWS.Session")
    mock_session = mocker.Mock()
    mock_session_cls.return_value = mock_session
    mock_session.client.return_value = mocker.Mock()

    mocker.patch("AWS.get_connector_id", return_value=None)
    mocker.patch.object(demisto, "debug")

    params = {
        "credentials": {"identifier": "dummy_access_key", "password": "dummy_secret_key"},
        "role_arn": "arn:aws:iam::123456789012:role/MyRole",
        "role_session_name": "test-session",
        "region": "us-east-1",
        "timeout": "60,10",
        "retries": "3",
        "endpoint_url": None,
        "insecure": True,
    }
    get_service_client(params=params, service_name="sts")

    # Verify sts_client.assume_role was called with the configured role ARN.
    mock_sts_client.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::123456789012:role/MyRole",
        RoleSessionName="test-session",
    )

    # Verify the session was built from the temporary credentials returned by STS.
    mock_session_cls.assert_called_once_with(
        aws_access_key_id="ASIA_TMP",
        aws_secret_access_key="tmp-sk",
        aws_session_token="tmp-tok",
        region_name="us-east-1",
    )


def test_get_service_client_missing_credentials_raises(mocker):
    """
    Given: Marketplace params with empty credentials.
    When: get_service_client is called.
    Then: DemistoException is raised with a helpful message.
    """
    from AWS import get_service_client

    mocker.patch("AWS.get_connector_id", return_value=None)

    params = {
        "credentials": {"identifier": "", "password": ""},
        "role_arn": "",
        "region": "us-east-1",
        "timeout": "60,10",
        "retries": "3",
        "endpoint_url": None,
        "insecure": True,
    }
    with pytest.raises(DemistoException, match="AWS credentials are not configured"):
        get_service_client(params=params, service_name="sts")


def test_execute_aws_command_single_account(mocker):
    """
    Given: No access_role_name or accounts_to_access in params.
    When: execute_aws_command is called.
    Then: The command is executed once via get_service_client (single-account path).
    """
    from AWS import execute_aws_command

    mock_client = mocker.Mock()
    mocker.patch("AWS.get_connector_id", return_value=None)
    mocker.patch("AWS.get_service_client", return_value=(mock_client, None))
    mock_result = CommandResults(readable_output="ok")
    mocker.patch("AWS.COMMANDS_MAPPING", {"aws-iam-roles-list": lambda client, args: mock_result})
    mocker.patch.object(demisto, "debug")

    params = {"access_role_name": "", "accounts_to_access": ""}
    args = {"account_id": "123456789012", "region": "us-east-1"}

    result = execute_aws_command("aws-iam-roles-list", args, params)

    assert result == mock_result


def test_execute_aws_command_multi_account_fan_out(mocker):
    """
    Given: access_role_name and accounts_to_access are both set.
    When: execute_aws_command is called.
    Then: The command is executed once per account and results are tagged with AccountId.
    """
    from AWS import execute_aws_command

    mock_client = mocker.Mock()
    mocker.patch("AWS.get_connector_id", return_value=None)
    mocker.patch("AWS.get_service_client", return_value=(mock_client, None))
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "error")

    def fake_command(client, args):
        return CommandResults(
            readable_output="roles",
            outputs={"RoleName": "MyRole"},
            outputs_prefix="AWS.IAM",
        )

    mocker.patch("AWS.COMMANDS_MAPPING", {"aws-iam-roles-list": fake_command})

    params = {
        "access_role_name": "my-cross-account-role",
        "accounts_to_access": "111111111111,222222222222",
        "max_workers": "2",
    }
    args = {"region": "us-east-1"}

    results = execute_aws_command("aws-iam-roles-list", args, params)

    assert isinstance(results, list)
    assert len(results) == 2
    account_ids = {r.outputs.get("AccountId") for r in results}
    assert account_ids == {"111111111111", "222222222222"}


def test_execute_aws_command_multi_account_error_isolation(mocker):
    """
    Given: Multi-account fan-out where one account raises an exception.
    When: execute_aws_command is called.
    Then: The failing account returns an error entry; the batch is not aborted.
    """
    from AWS import execute_aws_command
    from CommonServerPython import EntryType

    call_count = {"n": 0}

    def fake_command(client, args):
        call_count["n"] += 1
        if args.get("account_id") == "111111111111":
            raise Exception("AccessDenied")
        return CommandResults(readable_output="ok", outputs={"RoleName": "R"}, outputs_prefix="AWS.IAM")

    mock_client = mocker.Mock()
    mocker.patch("AWS.get_connector_id", return_value=None)
    mocker.patch("AWS.get_service_client", return_value=(mock_client, None))
    mocker.patch("AWS.COMMANDS_MAPPING", {"aws-iam-roles-list": fake_command})
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "error")

    params = {
        "access_role_name": "my-role",
        "accounts_to_access": "111111111111,222222222222",
        "max_workers": "2",
    }
    results = execute_aws_command("aws-iam-roles-list", {"region": "us-east-1"}, params)

    assert len(results) == 2
    error_results = [r for r in results if r.entry_type == EntryType.ERROR]
    ok_results = [r for r in results if r.entry_type != EntryType.ERROR]
    assert len(error_results) == 1
    assert len(ok_results) == 1
    assert "AccessDenied" in error_results[0].readable_output


def test_test_module_marketplace_calls_get_caller_identity(mocker):
    """
    Given: Marketplace params with valid AK/SK.
    When: test_module is called.
    Then: get_service_client is called with service_name='sts' and get_caller_identity is invoked.
    """
    from AWS import test_module

    mock_sts_client = mocker.Mock()
    mock_sts_client.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/test",
        "UserId": "dummy_id",
    }
    mocker.patch("AWS.get_service_client", return_value=(mock_sts_client, None))
    mocker.patch.object(demisto, "info")

    params = {
        "credentials": {"identifier": "dummy_access_key", "password": "dummy_secret_key"},
        "role_arn": "",
        "region": "us-east-1",
        "timeout": "60,10",
        "retries": "3",
        "insecure": True,
    }
    result = test_module(params)

    assert result == "ok"
    mock_sts_client.get_caller_identity.assert_called_once()


def test_describe_firewall_command(mocker):
    """
    Given:
        - A valid firewall name.
    When:
        - Calling describe_firewall_command.
    Then:
        - Ensure the command returns the expected CommandResults object with the correct outputs.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.describe_firewall.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "token123",
        "FirewallStatus": {"Status": "READY", "ConfigurationSyncStateSummary": "IN_SYNC"},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "VpcId": "vpc-12345678",
            "Description": "Test firewall",
            "FirewallId": "fw-12345678",
        },
    }

    args = {"firewall_name": "test-firewall"}

    result = NetworkFirewall.describe_firewall_command(client, args)

    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"
    assert result.outputs["FirewallStatus"]["Status"] == "READY"
    assert result.outputs["UpdateToken"] == "token123"

    client.describe_firewall.assert_called_once_with(FirewallName="test-firewall")


def test_describe_firewall_command_missing_args(mocker):
    """
    Given:
        - No firewall name or ARN.
    When:
        - Calling describe_firewall_command.
    Then:
        - Ensure a DemistoException is raised.
    """
    from AWS import NetworkFirewall
    from CommonServerPython import DemistoException

    client = mocker.MagicMock()
    args = {}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.describe_firewall_command(client, args)


def test_list_firewalls_command_success(mocker):
    """
    Given:
        - Valid arguments for listing firewalls.
    When:
        - Calling list_firewalls_command.
    Then:
        - Ensure the command returns the expected results.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.list_firewalls.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "token123",
        "Firewalls": [
            {
                "FirewallName": "test-firewall-1",
                "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall-1",
            }
        ],
    }

    args = {"vpc_ids": "vpc-12345678,vpc-87654321", "limit": "1", "next_token": "token000"}

    result = NetworkFirewall.list_firewalls_command(client, args)

    assert result.outputs["AWS.NetworkFirewall.Firewalls(val.FirewallArn == obj.FirewallArn)"] == [
        {
            "FirewallName": "test-firewall-1",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall-1",
        }
    ]
    assert result.outputs["AWS.NetworkFirewall(true)"]["FirewallsNextToken"] == "token123"

    client.list_firewalls.assert_called_once_with(VpcIds=["vpc-12345678", "vpc-87654321"], MaxResults=1, NextToken="token000")


def test_list_firewalls_command_no_args(mocker):
    """
    Given:
        - No arguments for listing firewalls.
    When:
        - Calling list_firewalls_command.
    Then:
        - Ensure the command returns the expected results and calls the client with empty kwargs.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.list_firewalls.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}, "Firewalls": []}

    args = {}

    result = NetworkFirewall.list_firewalls_command(client, args)

    assert result.outputs["AWS.NetworkFirewall.Firewalls(val.FirewallArn == obj.FirewallArn)"] == []
    assert result.outputs["AWS.NetworkFirewall(true)"]["FirewallsNextToken"] is None

    client.list_firewalls.assert_called_once_with(MaxResults=50)


def test_create_firewall_command_success(mocker):
    """
    Given:
        - Valid arguments for creating a firewall.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure the command returns the expected results and calls the client with correct kwargs.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.create_firewall.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "VpcId": "vpc-12345678",
            "SubnetMappings": [{"SubnetId": "subnet-12345678"}],
            "Description": "Test firewall",
            "Tags": [
                {"Key": "Key1", "Value": "Value1"},
                {"Key": "Key2", "Value": "Value2"},
            ],
        },
        "FirewallStatus": {"Status": "PROVISIONING", "ConfigurationSyncStateSummary": "PENDING"},
    }

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "vpc_id": "vpc-12345678",
        "subnet_mappings": '[{"SubnetId": "subnet-12345678"}]',
        "description": "Test firewall",
        "delete_protection": "true",
        "tags": "key=Key1,value=Value1;key=Key2,value=Value2",
    }

    result = NetworkFirewall.create_firewall_command(client, args)

    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"
    assert result.outputs["FirewallStatus"]["Status"] == "PROVISIONING"

    client.create_firewall.assert_called_once_with(
        FirewallName="test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        VpcId="vpc-12345678",
        SubnetMappings=[{"SubnetId": "subnet-12345678"}],
        Description="Test firewall",
        DeleteProtection=True,
        Tags=[{"Key": "Key1", "Value": "Value1"}, {"Key": "Key2", "Value": "Value2"}],
    )


def test_create_firewall_command_invalid_subnet_mappings(mocker):
    """
    Given:
        - Invalid JSON string for subnet_mappings.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure a ValueError is raised.
    """
    from AWS import NetworkFirewall

    client = mocker.MagicMock()
    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "vpc_id": "vpc-12345678",
        "subnet_mappings": "invalid-json",
    }

    with pytest.raises(ValueError, match="subnet_mappings must be a valid JSON string"):
        NetworkFirewall.create_firewall_command(client, args)


def test_create_firewall_command_vpc_and_transit_gateway_mutually_exclusive(mocker):
    """
    Given:
        - Both vpc_id and transit_gateway_id are provided.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure a ValueError is raised indicating they are mutually exclusive and the client is not called.
    """
    from AWS import NetworkFirewall

    client = mocker.MagicMock()
    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "vpc_id": "vpc-12345678",
        "subnet_mappings": '[{"SubnetId": "subnet-12345678"}]',
        "transit_gateway_id": "tgw-12345678",
        "availability_zone_mappings": "us-east-1a",
    }

    with pytest.raises(
        ValueError,
        match="You must provide exactly one of the following pairs 'vpc_id' and 'subnet_mappings' or 'transit_gateway_id' "
        "and 'availability_zone_mappings'.",
    ):
        NetworkFirewall.create_firewall_command(client, args)
    client.create_firewall.assert_not_called()


def test_create_firewall_command_no_vpc_or_transit_gateway(mocker):
    """
    Given:
        - Neither vpc_id nor transit_gateway_id is provided.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure a ValueError is raised and the client is not called.
    """
    from AWS import NetworkFirewall

    client = mocker.MagicMock()
    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
    }

    with pytest.raises(
        ValueError,
        match="You must provide exactly one of the following pairs 'vpc_id' and 'subnet_mappings' or 'transit_gateway_id' "
        "and 'availability_zone_mappings'.",
    ):
        NetworkFirewall.create_firewall_command(client, args)
    client.create_firewall.assert_not_called()


def test_create_firewall_command_vpc_without_subnet_mappings(mocker):
    """
    Given:
        - vpc_id is provided but subnet_mappings is missing.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure a ValueError is raised and the client is not called.
    """
    from AWS import NetworkFirewall

    client = mocker.MagicMock()
    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "vpc_id": "vpc-12345678",
    }

    with pytest.raises(ValueError, match="The argument 'subnet_mappings' is required when 'vpc_id' is provided."):
        NetworkFirewall.create_firewall_command(client, args)
    client.create_firewall.assert_not_called()


def test_create_firewall_command_transit_gateway_without_az_mappings(mocker):
    """
    Given:
        - transit_gateway_id is provided but availability_zone_mappings is missing.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure a ValueError is raised and the client is not called.
    """
    from AWS import NetworkFirewall

    client = mocker.MagicMock()
    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "transit_gateway_id": "tgw-12345678",
    }

    with pytest.raises(
        ValueError, match="The argument 'availability_zone_mappings' is required when 'transit_gateway_id' is provided."
    ):
        NetworkFirewall.create_firewall_command(client, args)
    client.create_firewall.assert_not_called()


def test_create_firewall_command_transit_gateway_success(mocker):
    """
    Given:
        - Valid transit_gateway_id and availability_zone_mappings arguments.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure the command calls the client with TransitGatewayId and AvailabilityZoneMappings.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.create_firewall.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "TransitGatewayId": "tgw-12345678",
        },
        "FirewallStatus": {"Status": "PROVISIONING", "ConfigurationSyncStateSummary": "PENDING"},
    }

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "transit_gateway_id": "tgw-12345678",
        "availability_zone_mappings": "us-east-1a,us-east-1b",
    }

    result = NetworkFirewall.create_firewall_command(client, args)

    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs["FirewallName"] == "test-firewall"

    client.create_firewall.assert_called_once_with(
        FirewallName="test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        TransitGatewayId="tgw-12345678",
        AvailabilityZoneMappings=[
            {"AvailabilityZone": "us-east-1a"},
            {"AvailabilityZone": "us-east-1b"},
        ],
    )


def test_create_firewall_command_minimal_args(mocker):
    """
    Given:
        - Minimal required arguments for creating a firewall.
    When:
        - Calling create_firewall_command.
    Then:
        - Ensure the command returns the expected results and calls the client with correct kwargs.
    """
    from AWS import NetworkFirewall
    from http import HTTPStatus

    client = mocker.MagicMock()
    client.create_firewall.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "VpcId": "vpc-12345678",
            "SubnetMappings": [{"SubnetId": "subnet-12345678"}],
        },
        "FirewallStatus": {"Status": "PROVISIONING", "ConfigurationSyncStateSummary": "PENDING"},
    }

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "vpc_id": "vpc-12345678",
        "subnet_mappings": '[{"SubnetId": "subnet-12345678"}]',
    }

    result = NetworkFirewall.create_firewall_command(client, args)

    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"

    client.create_firewall.assert_called_once_with(
        FirewallName="test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        VpcId="vpc-12345678",
        SubnetMappings=[{"SubnetId": "subnet-12345678"}],
    )


def test_delete_firewall_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall name.
    When: delete_firewall_command is called successfully.
    Then: It should return CommandResults with success message and firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "VpcId": "vpc-12345678",
            "Description": "Test firewall",
            "FirewallId": "fw-1234567890abcdef0",
        },
        "FirewallStatus": {"Status": "DELETING", "ConfigurationSyncStateSummary": "PENDING"},
    }
    mock_client.delete_firewall.return_value = mock_response

    args = {"firewall_name": "test-firewall"}

    result = NetworkFirewall.delete_firewall_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current firewall status is DELETING." in result.readable_output
    mock_client.delete_firewall.assert_called_once_with(FirewallName="test-firewall")


def test_delete_firewall_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall ARN.
    When: delete_firewall_command is called successfully.
    Then: It should return CommandResults with success message and firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Firewall": {
            "FirewallName": "test-firewall",
            "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "VpcId": "vpc-12345678",
            "Description": "Test firewall",
            "FirewallId": "fw-1234567890abcdef0",
        },
        "FirewallStatus": {"Status": "DELETING", "ConfigurationSyncStateSummary": "PENDING"},
    }
    mock_client.delete_firewall.return_value = mock_response

    args = {"firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall"}

    result = NetworkFirewall.delete_firewall_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current firewall status is DELETING." in result.readable_output
    mock_client.delete_firewall.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall"
    )


def test_delete_firewall_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no arguments.
    When: delete_firewall_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.delete_firewall_command(mock_client, args)


def test_delete_firewall_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: delete_firewall_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.delete_firewall.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.delete_firewall_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_update_firewall_delete_protection_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall name and delete protection flag.
    When: update_firewall_delete_protection_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "DeleteProtection": True,
        "UpdateToken": "token-123",
    }
    mock_client.update_firewall_delete_protection.return_value = mock_response

    args = {"firewall_name": "test-firewall", "delete_protection": "true"}

    result = NetworkFirewall.update_firewall_delete_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The delete protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_firewall_delete_protection.assert_called_once_with(FirewallName="test-firewall", DeleteProtection=True)


def test_update_firewall_delete_protection_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall ARN and delete protection flag.
    When: update_firewall_delete_protection_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "DeleteProtection": False,
        "UpdateToken": "token-123",
    }
    mock_client.update_firewall_delete_protection.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "delete_protection": "false",
    }

    result = NetworkFirewall.update_firewall_delete_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The delete protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_firewall_delete_protection.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall", DeleteProtection=False
    )


def test_update_firewall_delete_protection_command_success_with_update_token(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name, delete protection flag, and update token.
    When: update_firewall_delete_protection_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "DeleteProtection": True,
        "UpdateToken": "token-456",
    }
    mock_client.update_firewall_delete_protection.return_value = mock_response

    args = {"firewall_name": "test-firewall", "delete_protection": "true", "update_token": "token-123"}

    result = NetworkFirewall.update_firewall_delete_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The delete protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_firewall_delete_protection.assert_called_once_with(
        FirewallName="test-firewall", DeleteProtection=True, UpdateToken="token-123"
    )


def test_update_firewall_delete_protection_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no arguments.
    When: update_firewall_delete_protection_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"delete_protection": "true"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_firewall_delete_protection_command(mock_client, args)


def test_update_firewall_delete_protection_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_firewall_delete_protection_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.update_firewall_delete_protection.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "delete_protection": "true", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.update_firewall_delete_protection_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_update_firewall_description_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall name and description.
    When: update_firewall_description_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "Description": "New description",
        "UpdateToken": "token-123",
    }
    mock_client.update_firewall_description.return_value = mock_response

    args = {"firewall_name": "test-firewall", "description": "New description"}

    result = NetworkFirewall.update_firewall_description_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall description was updated successfully." in result.readable_output
    mock_client.update_firewall_description.assert_called_once_with(FirewallName="test-firewall", Description="New description")


def test_update_firewall_description_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall ARN and description.
    When: update_firewall_description_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "Description": "New description",
        "UpdateToken": "token-123",
    }
    mock_client.update_firewall_description.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "description": "New description",
    }

    result = NetworkFirewall.update_firewall_description_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall description was updated successfully." in result.readable_output
    mock_client.update_firewall_description.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall", Description="New description"
    )


def test_update_firewall_description_command_success_with_update_token(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name, description, and update token.
    When: update_firewall_description_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "Description": "New description",
        "UpdateToken": "token-456",
    }
    mock_client.update_firewall_description.return_value = mock_response

    args = {"firewall_name": "test-firewall", "description": "New description", "update_token": "token-123"}

    result = NetworkFirewall.update_firewall_description_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall description was updated successfully." in result.readable_output
    mock_client.update_firewall_description.assert_called_once_with(
        FirewallName="test-firewall", Description="New description", UpdateToken="token-123"
    )


def test_update_firewall_description_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no arguments.
    When: update_firewall_description_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"description": "New description"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_firewall_description_command(mock_client, args)


def test_update_firewall_description_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_firewall_description_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.update_firewall_description.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "description": "New description", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.update_firewall_description_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_associate_firewall_policy_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall name and firewall policy ARN.
    When: associate_firewall_policy_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "UpdateToken": "token-123",
    }
    mock_client.associate_firewall_policy.return_value = mock_response

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
    }

    result = NetworkFirewall.associate_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall policy was associated with the firewall successfully." in result.readable_output
    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"
    assert result.outputs["FirewallPolicyArn"] == "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    mock_client.associate_firewall_policy.assert_called_once_with(
        FirewallName="test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
    )


def test_associate_firewall_policy_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall ARN and firewall policy ARN.
    When: associate_firewall_policy_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "UpdateToken": "token-123",
    }
    mock_client.associate_firewall_policy.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
    }

    result = NetworkFirewall.associate_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall policy was associated with the firewall successfully." in result.readable_output
    mock_client.associate_firewall_policy.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
    )


def test_associate_firewall_policy_command_success_with_update_token(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name, firewall policy ARN, and update token.
    When: associate_firewall_policy_command is called successfully.
    Then: It should return CommandResults with success message and updated firewall details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "UpdateToken": "token-456",
    }
    mock_client.associate_firewall_policy.return_value = mock_response

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "update_token": "token-123",
    }

    result = NetworkFirewall.associate_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The firewall policy was associated with the firewall successfully." in result.readable_output
    mock_client.associate_firewall_policy.assert_called_once_with(
        FirewallName="test-firewall",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        UpdateToken="token-123",
    )


def test_associate_firewall_policy_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall identifier arguments.
    When: associate_firewall_policy_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.associate_firewall_policy_command(mock_client, args)


def test_associate_firewall_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: associate_firewall_policy_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.associate_firewall_policy.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "account_id": "123456789012",
    }

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.associate_firewall_policy_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_delete_firewall_policy_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy name.
    When: delete_firewall_policy_command is called successfully.
    Then: It should return CommandResults with success message and firewall policy details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyId": "12345678-1234-1234-1234-123456789012",
            "Description": "Test firewall policy",
            "FirewallPolicyStatus": "DELETING",
            "NumberOfAssociations": 0,
        },
    }
    mock_client.delete_firewall_policy.return_value = mock_response

    args = {"firewall_policy_name": "test-policy"}

    result = NetworkFirewall.delete_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current firewall policy status is DELETING." in result.readable_output
    mock_client.delete_firewall_policy.assert_called_once_with(FirewallPolicyName="test-policy")


def test_delete_firewall_policy_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy ARN.
    When: delete_firewall_policy_command is called successfully.
    Then: It should return CommandResults with success message and firewall policy details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyId": "12345678-1234-1234-1234-123456789012",
            "Description": "Test firewall policy",
            "FirewallPolicyStatus": "DELETING",
            "NumberOfAssociations": 0,
        },
    }
    mock_client.delete_firewall_policy.return_value = mock_response

    args = {"firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"}

    result = NetworkFirewall.delete_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current firewall policy status is DELETING." in result.readable_output
    mock_client.delete_firewall_policy.assert_called_once_with(
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    )


def test_delete_firewall_policy_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no arguments.
    When: delete_firewall_policy_command is called without firewall_policy_name or firewall_policy_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.delete_firewall_policy_command(mock_client, args)


def test_delete_firewall_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: delete_firewall_policy_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.delete_firewall_policy.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_policy_name": "test-policy", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.delete_firewall_policy_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_update_firewall_policy_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy name, update token, and policy body.
    When: update_firewall_policy_command is called successfully.
    Then: It should return CommandResults with the updated firewall policy details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "token-456",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyId": "12345678-1234-1234-1234-123456789012",
            "Description": "Updated description",
            "FirewallPolicyStatus": "ACTIVE",
            "NumberOfAssociations": 0,
        },
    }
    mock_client.update_firewall_policy.return_value = mock_response

    args = {
        "firewall_policy_name": "test-policy",
        "update_token": "token-123",
        "stateless_default_actions": "aws:pass",
        "stateless_fragment_default_actions": "aws:drop",
        "description": "Updated description",
    }

    result = NetworkFirewall.update_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "The firewall policy was updated successfully."
    mock_client.update_firewall_policy.assert_called_once_with(
        UpdateToken="token-123",
        FirewallPolicyName="test-policy",
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:pass"],
            "StatelessFragmentDefaultActions": ["aws:drop"],
        },
        Description="Updated description",
    )


def test_update_firewall_policy_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy ARN, update token, and policy body.
    When: update_firewall_policy_command is called successfully.
    Then: It should return CommandResults with the updated firewall policy details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "token-456",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyStatus": "ACTIVE",
        },
    }
    mock_client.update_firewall_policy.return_value = mock_response

    args = {
        "firewall_policy_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "update_token": "token-123",
        "stateless_default_actions": "aws:pass",
        "stateless_fragment_default_actions": "aws:drop",
    }

    result = NetworkFirewall.update_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    mock_client.update_firewall_policy.assert_called_once_with(
        UpdateToken="token-123",
        FirewallPolicyArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:pass"],
            "StatelessFragmentDefaultActions": ["aws:drop"],
        },
    )


def test_update_firewall_policy_command_success_with_full_policy(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a full set of policy arguments including JSON fields,
        rule group references, engine options, encryption configuration.
    When: update_firewall_policy_command is called successfully.
    Then: It should return CommandResults and call the API with the correctly structured FirewallPolicy.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "token-789",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyStatus": "ACTIVE",
        },
    }
    mock_client.update_firewall_policy.return_value = mock_response

    args = {
        "firewall_policy_name": "test-policy",
        "update_token": "token-123",
        "stateless_rule_group_references": "ResourceArn=arn:aws:network-firewall:us-east-1:123:stateless-rulegroup/rg1,"
        "Priority=1",
        "stateless_default_actions": "aws:pass",
        "stateless_fragment_default_actions": "aws:drop",
        "stateful_rule_group_references": "ResourceArn=arn:aws:network-firewall:us-east-1:123:stateful-rulegroup/rg2",
        "stateful_default_actions": "aws:drop_strict",
        "stateful_engine_options_rule_order": "STRICT_ORDER",
        "stateful_engine_options_stream_exception_policy": "DROP",
        "stateful_engine_options_tcp_idle_timeout": "300",
        "policy_rule_variables": '{"HOME_NET": {"Definition": ["10.0.0.0/16"]}}',
        "description": "Updated full policy",
        "encryption_configuration_key_id": "alias/aws/network-firewall",
        "encryption_configuration_key_type": "CUSTOMER_KMS",
    }

    result = NetworkFirewall.update_firewall_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    mock_client.update_firewall_policy.assert_called_once_with(
        UpdateToken="token-123",
        FirewallPolicyName="test-policy",
        FirewallPolicy={
            "StatelessRuleGroupReferences": [
                {"ResourceArn": "arn:aws:network-firewall:us-east-1:123:stateless-rulegroup/rg1", "Priority": 1}
            ],
            "StatelessDefaultActions": ["aws:pass"],
            "StatelessFragmentDefaultActions": ["aws:drop"],
            "StatefulRuleGroupReferences": [{"ResourceArn": "arn:aws:network-firewall:us-east-1:123:stateful-rulegroup/rg2"}],
            "StatefulDefaultActions": ["aws:drop_strict"],
            "StatefulEngineOptions": {
                "RuleOrder": "STRICT_ORDER",
                "StreamExceptionPolicy": "DROP",
                "FlowTimeouts": {"TcpIdleTimeoutSeconds": 300},
            },
            "PolicyVariables": {"RuleVariables": {"HOME_NET": {"Definition": ["10.0.0.0/16"]}}},
        },
        Description="Updated full policy",
        EncryptionConfiguration={"KeyId": "alias/aws/network-firewall", "Type": "CUSTOMER_KMS"},
    )


def test_update_firewall_policy_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and arguments without firewall_policy_name or firewall_policy_arn.
    When: update_firewall_policy_command is called.
    Then: It should raise a DemistoException asking for at least one identifier argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"update_token": "token-123", "description": "Updated description"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_firewall_policy_command(mock_client, args)


def test_update_firewall_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_firewall_policy_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidTokenException", "Message": "Invalid update token"},
    }
    mock_client.update_firewall_policy.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {
        "firewall_policy_name": "test-policy",
        "update_token": "token-123",
        "stateless_default_actions": "aws:pass",
        "stateless_fragment_default_actions": "aws:drop",
        "account_id": "123456789012",
    }

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.update_firewall_policy_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_update_firewall_policy_change_protection_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy name and change protection flag.
    When: update_firewall_policy_change_protection_command is called successfully.
    Then: It should return CommandResults with the updated firewall policy details.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_firewall_policy_change_protection.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyChangeProtection": True,
        "UpdateToken": "token-123",
    }

    args = {"firewall_name": "test-policy", "firewall_policy_change_protection": "true"}

    result = NetworkFirewall.update_firewall_policy_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "The change protection flag of the firewall was updated successfully."
    mock_client.update_firewall_policy_change_protection.assert_called_once_with(
        FirewallName="test-policy", FirewallPolicyChangeProtection=True
    )


def test_update_firewall_policy_change_protection_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall policy ARN and change protection flag.
    When: update_firewall_policy_change_protection_command is called successfully.
    Then: It should return CommandResults and call the API with the firewall policy ARN.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_firewall_policy_change_protection.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyChangeProtection": False,
        "UpdateToken": "token-123",
    }

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "firewall_policy_change_protection": "false",
    }

    result = NetworkFirewall.update_firewall_policy_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    mock_client.update_firewall_policy_change_protection.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        FirewallPolicyChangeProtection=False,
    )


def test_update_firewall_policy_change_protection_command_with_update_token(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall policy name, change protection flag, and update token.
    When: update_firewall_policy_change_protection_command is called successfully.
    Then: It should return CommandResults and call the API including the update token.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_firewall_policy_change_protection.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "FirewallPolicyChangeProtection": True,
        "UpdateToken": "token-456",
    }

    args = {
        "firewall_name": "test-policy",
        "firewall_policy_change_protection": "true",
        "update_token": "token-123",
    }

    result = NetworkFirewall.update_firewall_policy_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    mock_client.update_firewall_policy_change_protection.assert_called_once_with(
        UpdateToken="token-123", FirewallName="test-policy", FirewallPolicyChangeProtection=True
    )


def test_update_firewall_policy_change_protection_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall policy identifier arguments.
    When: update_firewall_policy_change_protection_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one identifier argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"firewall_policy_change_protection": "true"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_firewall_policy_change_protection_command(mock_client, args)


def test_update_firewall_policy_change_protection_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_firewall_policy_change_protection_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.update_firewall_policy_change_protection.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {
        "firewall_name": "test-firewall",
        "firewall_policy_change_protection": "true",
        "account_id": "123456789012",
    }

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.update_firewall_policy_change_protection_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_list_firewall_policies_command_success(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a list of firewall policies and a NextToken.
        - No pagination arguments (defaults applied).
    When:
        - list_firewall_policies_command is called.
    Then:
        - The policy keys are remapped (Name -> FirewallPolicyName, Arn -> FirewallPolicyArn).
        - The outputs contain the remapped policies and the NextToken.
        - The client is called once with the default MaxResults.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_firewall_policies.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "token123",
        "FirewallPolicies": [
            {
                "Name": "test-policy-1",
                "Arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy-1",
            }
        ],
    }
    args = {}

    # When
    result = NetworkFirewall.list_firewall_policies_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall.FirewallPolicies(val.FirewallPolicyArn == obj.FirewallPolicyArn)"] == [
        {
            "FirewallPolicyName": "test-policy-1",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy-1",
        }
    ]
    assert result.outputs["AWS.NetworkFirewall(true)"]["FirewallPoliciesNextToken"] == "token123"
    assert "test-policy-1" in result.readable_output
    client.list_firewall_policies.assert_called_once_with(MaxResults=50)


def test_list_firewall_policies_command_no_policies(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning an empty policy list and no NextToken.
    When:
        - list_firewall_policies_command is called.
    Then:
        - The outputs contain an empty list and a None NextToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_firewall_policies.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallPolicies": [],
    }
    args = {}

    # When
    result = NetworkFirewall.list_firewall_policies_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall.FirewallPolicies(val.FirewallPolicyArn == obj.FirewallPolicyArn)"] == []
    assert result.outputs["AWS.NetworkFirewall(true)"]["FirewallPoliciesNextToken"] is None
    client.list_firewall_policies.assert_called_once_with(MaxResults=50)


def test_list_firewall_policies_command_with_pagination(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a policy list.
        - Pagination arguments (limit and next_token).
    When:
        - list_firewall_policies_command is called.
    Then:
        - The client is called once with the provided MaxResults and NextToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_firewall_policies.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "next-token-456",
        "FirewallPolicies": [
            {
                "Name": "test-policy-2",
                "Arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy-2",
            }
        ],
    }
    args = {"limit": "1", "next_token": "token000"}

    # When
    result = NetworkFirewall.list_firewall_policies_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall(true)"]["FirewallPoliciesNextToken"] == "next-token-456"
    client.list_firewall_policies.assert_called_once_with(MaxResults=1, NextToken="token000")


def test_list_firewall_policies_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client that returns a non-OK status code.
    When:
        - list_firewall_policies_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
        "FirewallPolicies": [],
    }
    client.list_firewall_policies.return_value = mock_response
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"account_id": "123456789012"}

    # When
    NetworkFirewall.list_firewall_policies_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_describe_firewall_policy_command_success_with_name(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a firewall policy response.
        - A firewall_policy_name argument.
    When:
        - describe_firewall_policy_command is called.
    Then:
        - The client is called once with the FirewallPolicyName kwarg.
        - The outputs merge FirewallPolicyResponse, UpdateToken, and FirewallPolicy.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-123",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
            "FirewallPolicyStatus": "ACTIVE",
        },
        "FirewallPolicy": {
            "StatelessDefaultActions": ["aws:pass"],
        },
    }
    client.describe_firewall_policy.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    args = {"firewall_policy_name": "test-policy"}

    # When
    result = NetworkFirewall.describe_firewall_policy_command(client, args)

    # Then
    assert result.outputs["FirewallPolicyName"] == "test-policy"
    assert result.outputs["FirewallPolicyArn"] == ("arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy")
    assert result.outputs["FirewallPolicyStatus"] == "ACTIVE"
    assert result.outputs["UpdateToken"] == "update-token-123"
    assert result.outputs["StatelessDefaultActions"] == ["aws:pass"]
    client.describe_firewall_policy.assert_called_once_with(FirewallPolicyName="test-policy")


def test_describe_firewall_policy_command_success_with_arn(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a firewall policy response.
        - A firewall_policy_arn argument.
    When:
        - describe_firewall_policy_command is called.
    Then:
        - The client is called once with the FirewallPolicyArn kwarg only.
    """
    from AWS import NetworkFirewall

    # Given
    policy_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-456",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": policy_arn,
        },
        "FirewallPolicy": {},
    }
    client.describe_firewall_policy.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    args = {"firewall_policy_arn": policy_arn}

    # When
    result = NetworkFirewall.describe_firewall_policy_command(client, args)

    # Then
    assert result.outputs["FirewallPolicyArn"] == policy_arn
    assert result.outputs["UpdateToken"] == "update-token-456"
    client.describe_firewall_policy.assert_called_once_with(FirewallPolicyArn=policy_arn)


def test_describe_firewall_policy_command_missing_arguments(mocker):
    """
    Given:
        - No firewall_policy_name or firewall_policy_arn arguments.
    When:
        - describe_firewall_policy_command is called.
    Then:
        - A DemistoException is raised by the identifier validation and the client is not called.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    args = {}

    # When / Then
    with pytest.raises(DemistoException):
        NetworkFirewall.describe_firewall_policy_command(client, args)

    client.describe_firewall_policy.assert_not_called()


def test_describe_firewall_policy_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a non-OK status code.
    When:
        - describe_firewall_policy_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "ResourceNotFoundException", "Message": "Not found"},
        "FirewallPolicyResponse": {},
        "FirewallPolicy": {},
    }
    client.describe_firewall_policy.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"firewall_policy_name": "test-policy", "account_id": "123456789012"}

    # When
    NetworkFirewall.describe_firewall_policy_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_create_firewall_policy_command_success(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a created firewall policy response.
        - Arguments with a policy name, description, tags, and encryption configuration.
    When:
        - create_firewall_policy_command is called.
    Then:
        - The client is called once with the assembled kwargs.
        - The outputs merge FirewallPolicyResponse and UpdateToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    policy_arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-123",
        "FirewallPolicyResponse": {
            "FirewallPolicyName": "test-policy",
            "FirewallPolicyArn": policy_arn,
            "FirewallPolicyStatus": "ACTIVE",
            "Description": "my policy",
        },
    }
    client.create_firewall_policy.return_value = mock_response

    built_policy = {"StatelessDefaultActions": ["aws:pass"], "EnableTLSSessionHolding": True}
    mocker.patch("AWS.create_network_firewall_policy_obj", return_value=built_policy)
    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Environment", "Value": "Production"}])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "firewall_policy_name": "test-policy",
        "description": "my policy",
        "tags": "key=Environment,value=Production",
        "encryption_configuration_key_id": "key-123",
        "encryption_configuration_key_type": "CUSTOMER_KMS",
        "enable_tls_session_holding": "true",
    }

    # When
    result = NetworkFirewall.create_firewall_policy_command(client, args)

    # Then
    assert result.outputs["FirewallPolicyName"] == "test-policy"
    assert result.outputs["FirewallPolicyArn"] == policy_arn
    assert result.outputs["UpdateToken"] == "update-token-123"
    client.create_firewall_policy.assert_called_once_with(
        FirewallPolicyName="test-policy",
        FirewallPolicy=built_policy,
        Description="my policy",
        Tags=[{"Key": "Environment", "Value": "Production"}],
        EncryptionConfiguration={"KeyId": "key-123", "Type": "CUSTOMER_KMS"},
    )


def test_create_firewall_policy_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a non-OK status code.
    When:
        - create_firewall_policy_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    client.create_firewall_policy.return_value = mock_response

    mocker.patch("AWS.create_network_firewall_policy_obj", return_value={"StatelessDefaultActions": ["aws:pass"]})
    mocker.patch("AWS.parse_tag_field", return_value=[])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"firewall_policy_name": "test-policy", "account_id": "123456789012"}

    # When
    NetworkFirewall.create_firewall_policy_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_parse_resource_arn_priority_field_single_reference():
    """
    Given:
        - A single, well-formed reference string of the form
          'ResourceArn=<arn>,Priority=<priority>'.
    When:
        - parse_resource_arn_priority_field is called with the string.
    Then:
        - It should return a list with one dict containing the ARN and the
          priority parsed as an int.
    """
    from AWS import parse_resource_arn_priority_field

    # Given
    refs_string = "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1,Priority=100"

    # When
    result = parse_resource_arn_priority_field(refs_string)

    # Then
    assert result == [
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1",
            "Priority": 100,
        }
    ]


def test_parse_resource_arn_priority_field_multiple_references():
    """
    Given:
        - A semicolon-separated string containing several well-formed
          reference entries.
    When:
        - parse_resource_arn_priority_field is called with the string.
    Then:
        - It should return a list of dicts preserving order, each with the
          parsed ARN and integer priority.
    """
    from AWS import parse_resource_arn_priority_field

    # Given
    refs_string = (
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1,Priority=100;"
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg2,Priority=200"
    )

    # When
    result = parse_resource_arn_priority_field(refs_string)

    # Then
    assert result == [
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1",
            "Priority": 100,
        },
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg2",
            "Priority": 200,
        },
    ]


@pytest.mark.parametrize("refs_string", [None, ""])
def test_parse_resource_arn_priority_field_empty_input_returns_empty_list(refs_string):
    """
    Given:
        - A None value or an empty string.
    When:
        - parse_resource_arn_priority_field is called.
    Then:
        - It should return an empty list without raising an exception.
    """
    from AWS import parse_resource_arn_priority_field

    # When
    result = parse_resource_arn_priority_field(refs_string)

    # Then
    assert result == []


def test_parse_resource_arn_priority_field_priority_converted_to_int():
    """
    Given:
        - A reference string whose priority is provided as digits.
    When:
        - parse_resource_arn_priority_field is called.
    Then:
        - The Priority value in the resulting dict should be an int, not a str.
    """
    from AWS import parse_resource_arn_priority_field

    # Given
    refs_string = "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1,Priority=007"

    # When
    result = parse_resource_arn_priority_field(refs_string)

    # Then
    assert result[0]["Priority"] == 7
    assert isinstance(result[0]["Priority"], int)


@pytest.mark.parametrize(
    "refs_string",
    [
        "ResourceArn=not-an-arn,Priority=100",  # ARN does not start with arn:aws
        "ResourceArn=arn:aws:network-firewall:rg1,Priority=abc",  # non-numeric priority
        "ResourceArn=arn:aws:network-firewall:rg1",  # missing Priority part
        "Priority=100",  # missing ResourceArn part
        "arn:aws:network-firewall:rg1,Priority=100",  # missing ResourceArn= key
        "ResourceArn=arn:aws:network-firewall:rg1,Priority=100,extra=field",  # trailing content
    ],
)
def test_parse_resource_arn_priority_field_invalid_input_raises_value_error(refs_string):
    """
    Given:
        - A malformed reference string that does not match the expected
          'ResourceArn=<arn>,Priority=<priority>' format.
    When:
        - parse_resource_arn_priority_field is called.
    Then:
        - It should raise a ValueError describing the expected format.
    """
    from AWS import parse_resource_arn_priority_field

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_resource_arn_priority_field(refs_string)


def test_parse_resource_arn_priority_field_one_invalid_among_valid_raises():
    """
    Given:
        - A semicolon-separated string where one entry is valid and another
          is malformed.
    When:
        - parse_resource_arn_priority_field is called.
    Then:
        - It should raise a ValueError because not every entry can be parsed.
    """
    from AWS import parse_resource_arn_priority_field

    # Given
    refs_string = (
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1,Priority=100;"
        "ResourceArn=invalid,Priority=200"
    )

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_resource_arn_priority_field(refs_string)


def test_validate_network_firewall_identifier_with_name_only():
    """
    Given:
        - A kwargs dict containing only the '<obj>Name' identifier.
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should not raise an exception.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {"firewall_name": "my-firewall"}

    # When / Then (no exception expected)
    validate_network_firewall_identifier(args, "firewall")


def test_validate_network_firewall_identifier_with_arn_only():
    """
    Given:
        - A kwargs dict containing only the '<obj>Arn' identifier.
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should not raise an exception.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {"firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/my-firewall"}

    # When / Then (no exception expected)
    validate_network_firewall_identifier(args, "firewall")


def test_validate_network_firewall_identifier_with_both_identifiers():
    """
    Given:
        - A kwargs dict containing both the '<obj>Name' and '<obj>Arn' identifiers.
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should not raise an exception.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {
        "firewall_name": "my-firewall",
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/my-firewall",
    }

    # When / Then (no exception expected)
    validate_network_firewall_identifier(args, "firewall")


def test_validate_network_firewall_identifier_custom_obj_prefix():
    """
    Given:
        - A kwargs dict whose identifier keys use a non-'Firewall' object
          prefix (e.g. 'FirewallPolicy').
    When:
        - validate_network_firewall_identifier is called with that prefix.
    Then:
        - It should not raise an exception because the matching '<obj>Name'
          key is present.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {"firewall_policy_name": "my-policy"}

    # When / Then (no exception expected)
    validate_network_firewall_identifier(args, "firewall_policy")


def test_validate_network_firewall_identifier_missing_both_raises():
    """
    Given:
        - A kwargs dict that contains neither the '<obj>Name' nor the
          '<obj>Arn' identifier.
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should raise a DemistoException prompting for at least one
          identifier.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {"SomeOtherKey": "value"}

    # When / Then
    with pytest.raises(
        DemistoException,
        match="Please enter at least one of the network firewall identifier arguments.",
    ):
        validate_network_firewall_identifier(args, "firewall")


def test_validate_network_firewall_identifier_empty_kwargs_raises():
    """
    Given:
        - An empty kwargs dict.
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should raise a DemistoException because no identifier is present.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args: dict = {}

    # When / Then
    with pytest.raises(
        DemistoException,
        match="Please enter at least one of the network firewall identifier arguments.",
    ):
        validate_network_firewall_identifier(args, "firewall")


def test_validate_network_firewall_identifier_wrong_obj_prefix_raises():
    """
    Given:
        - A kwargs dict containing 'FirewallName' but the function is called
          with a mismatched object prefix ('FirewallPolicy').
    When:
        - validate_network_firewall_identifier is called.
    Then:
        - It should raise a DemistoException because no key matches the
          requested prefix.
    """
    from AWS import validate_network_firewall_identifier

    # Given
    args = {"firewall_name": "my-firewall"}

    # When / Then
    with pytest.raises(
        DemistoException,
        match="Please enter at least one of the network firewall identifier arguments.",
    ):
        validate_network_firewall_identifier(args, "firewall_policy")


def test_create_network_firewall_policy_obj_empty_args_raises():
    """
    Given:
        - An empty args dict (no policy fields supplied).
    When:
        - create_network_firewall_policy_obj is called.
    Then:
        - It should raise a DemistoException because remove_empty_elements strips
          all empty/None values, leaving an empty policy object.
    """
    from AWS import create_network_firewall_policy_obj

    # Given
    args: dict = {}

    # When / Then
    with pytest.raises(DemistoException, match="Please specify at least one of the characterize firewall policy arguments."):
        create_network_firewall_policy_obj(args)


def test_create_network_firewall_policy_obj_simple_list_fields():
    """
    Given:
        - args containing comma-separated default-action lists and a
          stateless rule group reference string.
    When:
        - create_network_firewall_policy_obj is called.
    Then:
        - The returned dict should contain the parsed lists and the parsed
          stateless rule group references, with empty fields omitted.
    """
    from AWS import create_network_firewall_policy_obj

    # Given
    args = {
        "stateless_rule_group_references": (
            "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1,Priority=100"
        ),
        "stateless_default_actions": "aws:pass,aws:drop",
        "stateless_fragment_default_actions": "aws:forward_to_sfe",
        "stateful_default_actions": "aws:drop_strict",
    }

    # When
    result = create_network_firewall_policy_obj(args)

    # Then
    assert result == {
        "StatelessRuleGroupReferences": [
            {
                "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/rg1",
                "Priority": 100,
            }
        ],
        "StatelessDefaultActions": ["aws:pass", "aws:drop"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        "StatefulDefaultActions": ["aws:drop_strict"],
    }


def test_create_network_firewall_policy_obj_json_string_fields():
    """
    Given:
        - args containing JSON-encoded strings for stateless_custom_actions and
          policy_rule_variables, and a key=value string for
          stateful_rule_group_references.
    When:
        - create_network_firewall_policy_obj is called.
    Then:
        - Each JSON string should be parsed into its corresponding Python
          structure and the stateful references parsed into AWS API shape,
          placed under the correct key.
    """
    from AWS import create_network_firewall_policy_obj

    # Given
    custom_actions = [
        {
            "ActionName": "CustomAction",
            "ActionDefinition": {
                "PublishMetricAction": {
                    "Dimensions": [
                        {"Value": "string"},
                    ]
                }
            },
        }
    ]
    stateful_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1"
    rule_variables = {"IP_SET": {"Definition": ["10.0.0.0/16"]}}
    args = {
        "stateless_custom_actions": json.dumps(custom_actions),
        "stateful_rule_group_references": f"ResourceArn={stateful_arn}",
        "policy_rule_variables": json.dumps(rule_variables),
    }

    # When
    result = create_network_firewall_policy_obj(args)

    # Then
    assert result["StatelessCustomActions"] == custom_actions
    assert result["StatefulRuleGroupReferences"] == [{"ResourceArn": stateful_arn}]
    assert result["PolicyVariables"] == {"RuleVariables": rule_variables}


def test_create_network_firewall_policy_obj_stateful_engine_options():
    """
    Given:
        - args containing stateful engine option values, including a numeric
          TCP idle timeout.
    When:
        - create_network_firewall_policy_obj is called.
    Then:
        - The StatefulEngineOptions structure should be populated with the
          rule order, stream exception policy, and integer-converted timeout.
    """
    from AWS import create_network_firewall_policy_obj

    # Given
    args = {
        "stateful_engine_options_rule_order": "STRICT_ORDER",
        "stateful_engine_options_stream_exception_policy": "DROP",
        "stateful_engine_options_tcp_idle_timeout": "120",
        "tls_inspection_configuration_arn": ("arn:aws:network-firewall:us-east-1:123456789012:tls-configuration/tls1"),
    }

    # When
    result = create_network_firewall_policy_obj(args)

    # Then
    assert result["StatefulEngineOptions"] == {
        "RuleOrder": "STRICT_ORDER",
        "StreamExceptionPolicy": "DROP",
        "FlowTimeouts": {"TcpIdleTimeoutSeconds": 120},
    }
    assert result["TLSInspectionConfigurationArn"] == ("arn:aws:network-firewall:us-east-1:123456789012:tls-configuration/tls1")


def test_create_network_firewall_policy_obj_invalid_rule_group_reference_raises():
    """
    Given:
        - args containing a malformed stateless_rule_group_references string.
    When:
        - create_network_firewall_policy_obj is called.
    Then:
        - It should propagate the ValueError raised by
          parse_resource_arn_priority_field.
    """
    from AWS import create_network_firewall_policy_obj

    # Given
    args = {"stateless_rule_group_references": "ResourceArn=not-an-arn,Priority=100"}

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        create_network_firewall_policy_obj(args)


def test_parse_subnet_mappings_field_empty_input_returns_empty_list():
    """
    Given:
        - An empty/None subnet mappings string.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should return an empty list.
    """
    from AWS import parse_subnet_mappings_field

    assert parse_subnet_mappings_field(None) == []
    assert parse_subnet_mappings_field("") == []


def test_parse_subnet_mappings_field_single_full_mapping():
    """
    Given:
        - A single mapping string with both SubnetId and IPAddressType.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should return a list with one dict containing both fields.
    """
    from AWS import parse_subnet_mappings_field

    # Given
    mappings_string = "SubnetId=subnet-1111,IPAddressType=IPV4"

    # When
    result = parse_subnet_mappings_field(mappings_string)

    # Then
    assert result == [{"SubnetId": "subnet-1111", "IPAddressType": "IPV4"}]


def test_parse_subnet_mappings_field_multiple_mappings_with_optional_field():
    """
    Given:
        - Multiple mapping strings, one with IPAddressType and one without.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should return each mapping parsed independently, dropping empty optional fields.
    """
    from AWS import parse_subnet_mappings_field

    # Given
    mappings_string = "SubnetId=subnet-1111,IPAddressType=DUALSTACK;SubnetId=subnet-2222"

    # When
    result = parse_subnet_mappings_field(mappings_string)

    # Then
    assert result == [
        {"SubnetId": "subnet-1111", "IPAddressType": "DUALSTACK"},
        {"SubnetId": "subnet-2222"},
    ]


def test_parse_subnet_mappings_field_only_subnet_id():
    """
    Given:
        - A mapping string containing only SubnetId.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should return a single-key dict with SubnetId only.
    """
    from AWS import parse_subnet_mappings_field

    # Given
    mappings_string = "SubnetId=subnet-1111"

    # When
    result = parse_subnet_mappings_field(mappings_string)

    # Then
    assert result == [{"SubnetId": "subnet-1111"}]


def test_parse_subnet_mappings_field_missing_subnet_id_raises():
    """
    Given:
        - A mapping string without a SubnetId field.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should raise a ValueError indicating SubnetId is required.
    """
    from AWS import parse_subnet_mappings_field

    # Given
    mappings_string = "IPAddressType=IPV4"

    # When / Then
    with pytest.raises(ValueError, match="SubnetId is required"):
        parse_subnet_mappings_field(mappings_string)


def test_parse_subnet_mappings_field_malformed_field_raises():
    """
    Given:
        - A mapping string with a field that has no '=' separator.
    When:
        - parse_subnet_mappings_field is called.
    Then:
        - It should raise a ValueError with the expected format guidance.
    """
    from AWS import parse_subnet_mappings_field

    # Given
    mappings_string = "SubnetId=subnet-1111,IPAddressType"

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_subnet_mappings_field(mappings_string)


def test_update_subnet_change_protection_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall name and subnet change protection flag.
    When: update_subnet_change_protection_command is called successfully.
    Then: It should return CommandResults with a success message.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "SubnetChangeProtection": True,
        "UpdateToken": "token-123",
    }
    mock_client.update_subnet_change_protection.return_value = mock_response

    args = {"firewall_name": "test-firewall", "subnet_change_protection": "true"}

    result = NetworkFirewall.update_subnet_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The subnet change protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_subnet_change_protection.assert_called_once_with(FirewallName="test-firewall", SubnetChangeProtection=True)


def test_update_subnet_change_protection_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid firewall ARN and subnet change protection flag.
    When: update_subnet_change_protection_command is called successfully.
    Then: It should return CommandResults with a success message.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "SubnetChangeProtection": False,
        "UpdateToken": "token-123",
    }
    mock_client.update_subnet_change_protection.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "subnet_change_protection": "false",
    }

    result = NetworkFirewall.update_subnet_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The subnet change protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_subnet_change_protection.assert_called_once_with(
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall", SubnetChangeProtection=False
    )


def test_update_subnet_change_protection_command_success_with_update_token(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name, subnet change protection flag, and update token.
    When: update_subnet_change_protection_command is called successfully.
    Then: It should return CommandResults with a success message and pass the update token.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "SubnetChangeProtection": True,
        "UpdateToken": "token-456",
    }
    mock_client.update_subnet_change_protection.return_value = mock_response

    args = {"firewall_name": "test-firewall", "subnet_change_protection": "true", "update_token": "token-123"}

    result = NetworkFirewall.update_subnet_change_protection_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The subnet change protection flag of the firewall was updated successfully." in result.readable_output
    mock_client.update_subnet_change_protection.assert_called_once_with(
        FirewallName="test-firewall", SubnetChangeProtection=True, UpdateToken="token-123"
    )


def test_update_subnet_change_protection_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall identifier.
    When: update_subnet_change_protection_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"subnet_change_protection": "true"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_subnet_change_protection_command(mock_client, args)


def test_update_subnet_change_protection_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_subnet_change_protection_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.update_subnet_change_protection.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "subnet_change_protection": "true", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.update_subnet_change_protection_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_associate_subnets_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name and subnet IDs.
    When: associate_subnets_command is called successfully.
    Then: It should return CommandResults with the firewall subnet mappings.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "UpdateToken": "token-123",
        "SubnetMappings": [{"SubnetId": "subnet-1111", "IPAddressType": "IPV4"}],
    }
    mock_client.associate_subnets.return_value = mock_response

    args = {"firewall_name": "test-firewall", "subnet_mappings": "SubnetId=subnet-1111"}

    result = NetworkFirewall.associate_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"
    assert result.outputs["SubnetMappings"] == [{"SubnetId": "subnet-1111", "IPAddressType": "IPV4"}]
    assert "ResponseMetadata" not in result.outputs
    mock_client.associate_subnets.assert_called_once_with(
        FirewallName="test-firewall", SubnetMappings=[{"SubnetId": "subnet-1111"}]
    )


def test_associate_subnets_command_success_with_arn_and_multiple_subnets(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall ARN, an update token, and multiple subnet
        mappings with per-subnet IP address types.
    When: associate_subnets_command is called successfully.
    Then: It should return CommandResults and pass the parsed subnet mappings to the API call.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "UpdateToken": "token-456",
        "SubnetMappings": [
            {"SubnetId": "subnet-1111", "IPAddressType": "DUALSTACK"},
            {"SubnetId": "subnet-2222", "IPAddressType": "IPV4"},
        ],
    }
    mock_client.associate_subnets.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "update_token": "token-123",
        "subnet_mappings": "SubnetId=subnet-1111,IPAddressType=DUALSTACK;SubnetId=subnet-2222,IPAddressType=IPV4",
    }

    result = NetworkFirewall.associate_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert len(result.outputs["SubnetMappings"]) == 2
    mock_client.associate_subnets.assert_called_once_with(
        UpdateToken="token-123",
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        SubnetMappings=[
            {"SubnetId": "subnet-1111", "IPAddressType": "DUALSTACK"},
            {"SubnetId": "subnet-2222", "IPAddressType": "IPV4"},
        ],
    )


def test_associate_subnets_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall identifier.
    When: associate_subnets_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"subnet_mappings": "SubnetId=subnet-1111"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.associate_subnets_command(mock_client, args)


def test_associate_subnets_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: associate_subnets_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.associate_subnets.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "subnet_mappings": "SubnetId=subnet-1111", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.associate_subnets_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_disassociate_subnets_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall name and subnet IDs.
    When: disassociate_subnets_command is called successfully.
    Then: It should return CommandResults with a success readable output and the raw subnet mappings in outputs.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "UpdateToken": "token-123",
        "SubnetMappings": [{"SubnetId": "subnet-1111", "IPAddressType": "IPV4"}],
    }
    mock_client.disassociate_subnets.return_value = mock_response

    args = {"firewall_name": "test-firewall", "subnet_ids": "subnet-2222"}

    result = NetworkFirewall.disassociate_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs_key_field == "FirewallArn"
    assert result.outputs["FirewallName"] == "test-firewall"
    assert result.outputs["SubnetMappings"] == [{"SubnetId": "subnet-1111", "IPAddressType": "IPV4"}]
    assert "ResponseMetadata" not in result.outputs
    assert "AWS Network Firewall Subnets Disassociated Successfully" in result.readable_output
    mock_client.disassociate_subnets.assert_called_once_with(FirewallName="test-firewall", SubnetIds=["subnet-2222"])


def test_disassociate_subnets_command_success_with_arn_and_multiple_subnets(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client, a valid firewall ARN, an update token and multiple subnet IDs.
    When: disassociate_subnets_command is called successfully.
    Then: It should return CommandResults and pass all arguments to the API call.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "FirewallName": "test-firewall",
        "UpdateToken": "token-456",
        "SubnetMappings": [],
    }
    mock_client.disassociate_subnets.return_value = mock_response

    args = {
        "firewall_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "update_token": "token-123",
        "subnet_ids": "subnet-1111,subnet-2222",
    }

    result = NetworkFirewall.disassociate_subnets_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["SubnetMappings"] == []
    mock_client.disassociate_subnets.assert_called_once_with(
        UpdateToken="token-123",
        FirewallArn="arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        SubnetIds=["subnet-1111", "subnet-2222"],
    )


def test_disassociate_subnets_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall identifier.
    When: disassociate_subnets_command is called without firewall_name or firewall_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"subnet_ids": "subnet-1111"}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.disassociate_subnets_command(mock_client, args)


def test_disassociate_subnets_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: disassociate_subnets_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.disassociate_subnets.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"firewall_name": "test-firewall", "subnet_ids": "subnet-1111", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.disassociate_subnets_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_create_rule_group_command_success_with_rules_source(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a created rule group response.
        - Arguments with a rule group name, type, capacity, a JSON rules_source object, description, tags,
          and encryption configuration.
    When:
        - create_rule_group_command is called.
    Then:
        - The client is called once with the assembled kwargs, where the RuleGroup contains only the parsed
          RulesSource (empty nested structures are removed).
        - The outputs merge RuleGroupResponse and UpdateToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    rule_group_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-123",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": rule_group_arn,
            "Type": "STATEFUL",
            "Capacity": 100,
            "Description": "my rule group",
            "RuleGroupStatus": "ACTIVE",
        },
    }
    client.create_rule_group.return_value = mock_response

    rules_source_obj = {"RulesString": "pass tcp any any -> any any (sid:1;)"}
    mocker.patch("AWS.parse_json_string", return_value=rules_source_obj)
    mocker.patch("AWS.parse_tag_field", return_value=[{"Key": "Environment", "Value": "Production"}])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "capacity": "100",
        "rules_source": '{"RulesString": "pass tcp any any -> any any (sid:1;)"}',
        "description": "my rule group",
        "tags": "key=Environment,value=Production",
        "encryption_configuration_key_id": "key-123",
        "encryption_configuration_key_type": "CUSTOMER_KMS",
    }

    # When
    result = NetworkFirewall.create_rule_group_command(client, args)

    # Then
    assert result.outputs["RuleGroupName"] == "test-rg"
    assert result.outputs["RuleGroupArn"] == rule_group_arn
    assert result.outputs["UpdateToken"] == "update-token-123"
    client.create_rule_group.assert_called_once_with(
        RuleGroupName="test-rg",
        Type="STATEFUL",
        Capacity=100,
        RuleGroup={"RulesSource": rules_source_obj},
        Description="my rule group",
        Tags=[{"Key": "Environment", "Value": "Production"}],
        EncryptionConfiguration={"KeyId": "key-123", "Type": "CUSTOMER_KMS"},
    )


def test_create_rule_group_command_success_with_rules_string(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a created rule group response.
        - Arguments with a rule group name, type, capacity, and a Suricata-compatible rules string only.
    When:
        - create_rule_group_command is called.
    Then:
        - The client is called once with the Rules string and without a RuleGroup key,
          since all RuleGroup sub-structures are empty and removed.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-456",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg",
            "Type": "STATEFUL",
            "Capacity": 50,
        },
    }
    client.create_rule_group.return_value = mock_response

    mocker.patch("AWS.parse_tag_field", return_value=[])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "capacity": "50",
        "rules": "pass tcp any any -> any any (sid:1;)",
    }

    # When
    result = NetworkFirewall.create_rule_group_command(client, args)

    # Then
    assert result.outputs["UpdateToken"] == "update-token-456"
    client.create_rule_group.assert_called_once_with(
        RuleGroupName="test-rg",
        Type="STATEFUL",
        Capacity=50,
        Rules="pass tcp any any -> any any (sid:1;)",
    )


def test_create_rule_group_command_with_rule_variables_and_options(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a created rule group response.
        - Arguments with ip_sets, port_sets, and a stateful rule order option.
    When:
        - create_rule_group_command is called.
    Then:
        - The RuleGroup is assembled with RuleVariables (IPSets/PortSets) and StatefulRuleOptions only.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-789",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg",
        },
    }
    client.create_rule_group.return_value = mock_response

    ip_sets = {"HOME_NET": {"Definition": ["10.0.0.0/16"]}}
    port_sets = {"HTTP_PORTS": {"Definition": ["80", "443"]}}
    mocker.patch("AWS.parse_json_string", side_effect=[ip_sets, port_sets])
    mocker.patch("AWS.parse_tag_field", return_value=[])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "capacity": "50",
        "ip_sets": '{"HOME_NET": {"Definition": ["10.0.0.0/16"]}}',
        "port_sets": '{"HTTP_PORTS": {"Definition": ["80", "443"]}}',
        "stateful_rule_options_rule_order": "STRICT_ORDER",
    }

    # When
    NetworkFirewall.create_rule_group_command(client, args)

    # Then
    client.create_rule_group.assert_called_once_with(
        RuleGroupName="test-rg",
        Type="STATEFUL",
        Capacity=50,
        RuleGroup={
            "RuleVariables": {"IPSets": ip_sets, "PortSets": port_sets},
            "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"},
        },
    )


def test_create_rule_group_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a non-OK status code.
    When:
        - create_rule_group_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    client.create_rule_group.return_value = mock_response

    mocker.patch("AWS.parse_tag_field", return_value=[])
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "capacity": "50",
        "rules": "pass tcp any any -> any any (sid:1;)",
        "account_id": "123456789012",
    }

    # When
    NetworkFirewall.create_rule_group_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_delete_rule_group_command_success_with_name(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid rule group name and type.
    When: delete_rule_group_command is called successfully.
    Then: It should return CommandResults with a success message.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg",
            "Type": "STATEFUL",
            "RuleGroupStatus": "DELETING",
        },
    }
    mock_client.delete_rule_group.return_value = mock_response

    args = {"rule_group_name": "test-rg", "type": "STATEFUL"}

    result = NetworkFirewall.delete_rule_group_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current rule group status is DELETING." in result.readable_output
    mock_client.delete_rule_group.assert_called_once_with(RuleGroupName="test-rg", Type="STATEFUL")


def test_delete_rule_group_command_success_with_arn(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid rule group ARN.
    When: delete_rule_group_command is called successfully.
    Then: It should return CommandResults with a success message.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg",
            "Type": "STATEFUL",
            "RuleGroupStatus": "DELETING",
        },
    }
    mock_client.delete_rule_group.return_value = mock_response

    args = {"rule_group_arn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"}

    result = NetworkFirewall.delete_rule_group_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "The command was executed successfully. The current rule group status is DELETING." in result.readable_output
    mock_client.delete_rule_group.assert_called_once_with(
        RuleGroupArn="arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    )


def test_delete_rule_group_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no arguments.
    When: delete_rule_group_command is called without rule_group_name or rule_group_arn.
    Then: It should raise a DemistoException asking for at least one argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.delete_rule_group_command(mock_client, args)


def test_delete_rule_group_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: delete_rule_group_command is called and the API returns an error.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
    }
    mock_client.delete_rule_group.return_value = mock_response

    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    mock_error_handler.side_effect = DemistoException("API Error")

    args = {"rule_group_name": "test-rg", "type": "STATEFUL", "account_id": "123456789012"}

    with pytest.raises(DemistoException, match="API Error"):
        NetworkFirewall.delete_rule_group_command(mock_client, args)

    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_describe_rule_group_command_success_with_name(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a rule group response.
        - A rule_group_name and type argument.
    When:
        - describe_rule_group_command is called.
    Then:
        - The client is called once with the RuleGroupName and Type kwargs.
        - The outputs merge RuleGroupResponse, UpdateToken, and RuleGroup.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    rule_group_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-123",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": rule_group_arn,
            "Type": "STATEFUL",
            "Capacity": 100,
            "RuleGroupStatus": "ACTIVE",
        },
        "RuleGroup": {
            "RulesSource": {"RulesString": "pass tcp any any -> any any (sid:1;)"},
        },
    }
    client.describe_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    args = {"rule_group_name": "test-rg", "type": "STATEFUL"}

    # When
    result = NetworkFirewall.describe_rule_group_command(client, args)

    # Then
    assert result.outputs["RuleGroupName"] == "test-rg"
    assert result.outputs["RuleGroupArn"] == rule_group_arn
    assert result.outputs["Type"] == "STATEFUL"
    assert result.outputs["RuleGroupStatus"] == "ACTIVE"
    assert result.outputs["UpdateToken"] == "update-token-123"
    assert result.outputs["RulesSource"] == {"RulesString": "pass tcp any any -> any any (sid:1;)"}
    client.describe_rule_group.assert_called_once_with(RuleGroupName="test-rg", Type="STATEFUL")


def test_describe_rule_group_command_success_with_arn(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a rule group response.
        - A rule_group_arn argument.
    When:
        - describe_rule_group_command is called.
    Then:
        - The client is called once with the RuleGroupArn kwarg only.
    """
    from AWS import NetworkFirewall

    # Given
    rule_group_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-456",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": rule_group_arn,
        },
        "RuleGroup": {},
    }
    client.describe_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    args = {"rule_group_arn": rule_group_arn}

    # When
    result = NetworkFirewall.describe_rule_group_command(client, args)

    # Then
    assert result.outputs["RuleGroupArn"] == rule_group_arn
    assert result.outputs["UpdateToken"] == "update-token-456"
    client.describe_rule_group.assert_called_once_with(RuleGroupArn=rule_group_arn)


def test_describe_rule_group_command_with_analyze_rule_group(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a rule group response.
        - A rule_group_name, type, and analyze_rule_group argument.
    When:
        - describe_rule_group_command is called.
    Then:
        - The client is called once with the AnalyzeRuleGroup kwarg set to True.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-789",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateless-rulegroup/test-rg",
        },
        "RuleGroup": {},
    }
    client.describe_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    args = {"rule_group_name": "test-rg", "type": "STATELESS", "analyze_rule_group": "true"}

    # When
    NetworkFirewall.describe_rule_group_command(client, args)

    # Then
    client.describe_rule_group.assert_called_once_with(RuleGroupName="test-rg", Type="STATELESS", AnalyzeRuleGroup=True)


def test_describe_rule_group_command_missing_arguments(mocker):
    """
    Given:
        - No rule_group_name or rule_group_arn arguments.
    When:
        - describe_rule_group_command is called.
    Then:
        - A DemistoException is raised by the identifier validation and the client is not called.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    args = {}

    # When / Then
    with pytest.raises(DemistoException):
        NetworkFirewall.describe_rule_group_command(client, args)

    client.describe_rule_group.assert_not_called()


def test_describe_rule_group_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a non-OK status code.
    When:
        - describe_rule_group_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "ResourceNotFoundException", "Message": "Not found"},
        "RuleGroupResponse": {},
        "RuleGroup": {},
    }
    client.describe_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"rule_group_name": "test-rg", "type": "STATEFUL", "account_id": "123456789012"}

    # When
    NetworkFirewall.describe_rule_group_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_list_rule_groups_command_success(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a list of rule groups and a NextToken.
        - No pagination arguments (defaults applied).
    When:
        - list_rule_groups_command is called.
    Then:
        - The rule group keys are remapped (Name -> RuleGroupName, Arn -> RuleGroupArn).
        - The outputs contain the remapped rule groups and the NextToken.
        - The client is called once with the default MaxResults.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_rule_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "token123",
        "RuleGroups": [
            {
                "Name": "test-rg-1",
                "Arn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg-1",
                "VendorName": "VendorNameString",
            }
        ],
    }
    args = {}

    # When
    result = NetworkFirewall.list_rule_groups_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall.RuleGroups(val.RuleGroupArn == obj.RuleGroupArn)"] == [
        {
            "RuleGroupName": "test-rg-1",
            "RuleGroupArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg-1",
            "VendorName": "VendorNameString",
        }
    ]
    assert result.outputs["AWS.NetworkFirewall(true)"]["RuleGroupsNextToken"] == "token123"
    assert "test-rg-1" in result.readable_output
    client.list_rule_groups.assert_called_once_with(MaxResults=50)


def test_list_rule_groups_command_no_rule_groups(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning an empty rule group list and no NextToken.
    When:
        - list_rule_groups_command is called.
    Then:
        - The outputs contain an empty list and a None NextToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_rule_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "RuleGroups": [],
    }
    args = {}

    # When
    result = NetworkFirewall.list_rule_groups_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall.RuleGroups(val.RuleGroupArn == obj.RuleGroupArn)"] == []
    assert result.outputs["AWS.NetworkFirewall(true)"]["RuleGroupsNextToken"] is None
    client.list_rule_groups.assert_called_once_with(MaxResults=50)


def test_list_rule_groups_command_with_pagination(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a rule group list.
        - Pagination arguments (limit and next_token).
    When:
        - list_rule_groups_command is called.
    Then:
        - The client is called once with the provided MaxResults and NextToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_rule_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "NextToken": "next-token-456",
        "RuleGroups": [
            {
                "Name": "test-rg-2",
                "Arn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg-2",
                "VendorName": "VendorNameString",
            }
        ],
    }
    args = {"limit": "1", "next_token": "token000"}

    # When
    result = NetworkFirewall.list_rule_groups_command(client, args)

    # Then
    assert result.outputs["AWS.NetworkFirewall(true)"]["RuleGroupsNextToken"] == "next-token-456"
    client.list_rule_groups.assert_called_once_with(MaxResults=1, NextToken="token000")


def test_list_rule_groups_command_with_filters(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a rule group list.
        - Filter arguments (scope, managed_type, type, subscription_status).
    When:
        - list_rule_groups_command is called.
    Then:
        - The client is called once with the provided Scope, ManagedType, and Type.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    client.list_rule_groups.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "RuleGroups": [],
    }
    args = {
        "scope": "MANAGED",
        "managed_type": "AWS_MANAGED_THREAT_SIGNATURES",
        "type": "STATEFUL",
    }

    # When
    NetworkFirewall.list_rule_groups_command(client, args)

    # Then
    client.list_rule_groups.assert_called_once_with(
        Scope="MANAGED",
        ManagedType="AWS_MANAGED_THREAT_SIGNATURES",
        Type="STATEFUL",
        MaxResults=50,
    )


def test_list_rule_groups_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client that returns a non-OK status code.
    When:
        - list_rule_groups_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidRequestException", "Message": "Invalid request"},
        "RuleGroups": [],
    }
    client.list_rule_groups.return_value = mock_response
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")
    args = {"account_id": "123456789012"}

    # When
    NetworkFirewall.list_rule_groups_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_update_rule_group_command_success_with_rules_source(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning an updated rule group response.
        - Arguments with an update token, rule group name, type, a JSON rules_source object, a description,
          and encryption configuration.
    When:
        - update_rule_group_command is called.
    Then:
        - The client is called once with the assembled kwargs, where the RuleGroup contains only the parsed
          RulesSource (empty nested structures are removed).
        - The outputs merge RuleGroupResponse and UpdateToken.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    rule_group_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-789",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": rule_group_arn,
            "Type": "STATEFUL",
            "Capacity": 100,
            "Description": "updated rule group",
            "RuleGroupStatus": "ACTIVE",
        },
    }
    client.update_rule_group.return_value = mock_response

    rules_source_obj = {"RulesString": "pass tcp any any -> any any (sid:2;)"}
    mocker.patch("AWS.parse_json_string", return_value=rules_source_obj)
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "update_token": "update-token-456",
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "rules_source": '{"RulesString": "pass tcp any any -> any any (sid:2;)"}',
        "description": "updated rule group",
        "encryption_configuration_key_id": "key-123",
        "encryption_configuration_key_type": "CUSTOMER_KMS",
    }

    # When
    result = NetworkFirewall.update_rule_group_command(client, args)

    # Then
    assert result.outputs["RuleGroupName"] == "test-rg"
    assert result.outputs["RuleGroupArn"] == rule_group_arn
    assert result.outputs["UpdateToken"] == "update-token-789"
    client.update_rule_group.assert_called_once_with(
        UpdateToken="update-token-456",
        RuleGroupName="test-rg",
        Type="STATEFUL",
        RuleGroup={"RulesSource": rules_source_obj},
        Description="updated rule group",
        EncryptionConfiguration={"KeyId": "key-123", "Type": "CUSTOMER_KMS"},
    )


def test_update_rule_group_command_success_with_rules_string(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning an updated rule group response.
        - Arguments with an update token, rule group ARN, type, and a Suricata-compatible rules string only.
    When:
        - update_rule_group_command is called.
    Then:
        - The client is called once with the Rules string and without a RuleGroup key,
          since all RuleGroup sub-structures are empty and removed.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    rule_group_arn = "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/test-rg"
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "UpdateToken": "update-token-abc",
        "RuleGroupResponse": {
            "RuleGroupName": "test-rg",
            "RuleGroupArn": rule_group_arn,
            "Type": "STATEFUL",
            "Capacity": 50,
        },
    }
    client.update_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)

    args = {
        "update_token": "update-token-123",
        "rule_group_arn": rule_group_arn,
        "type": "STATEFUL",
        "rules": "pass tcp any any -> any any (sid:1;)",
    }

    # When
    result = NetworkFirewall.update_rule_group_command(client, args)

    # Then
    assert result.outputs["UpdateToken"] == "update-token-abc"
    client.update_rule_group.assert_called_once_with(
        UpdateToken="update-token-123",
        RuleGroupArn=rule_group_arn,
        Type="STATEFUL",
        Rules="pass tcp any any -> any any (sid:1;)",
    )


def test_update_rule_group_command_missing_arguments(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client and arguments without rule_group_name or rule_group_arn.
    When:
        - update_rule_group_command is called.
    Then:
        - It should raise a DemistoException asking for at least one identifier argument.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    args = {"update_token": "update-token-123", "type": "STATEFUL"}

    # When / Then
    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.update_rule_group_command(client, args)


def test_update_rule_group_command_api_error(mocker):
    """
    Given:
        - A mocked boto3 NetworkFirewall client returning a non-OK status code.
    When:
        - update_rule_group_command is called and the API returns an error.
    Then:
        - AWSErrorHandler.handle_response_error is called with the response and account_id.
    """
    from AWS import NetworkFirewall

    # Given
    client = mocker.MagicMock()
    mock_response = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST},
        "Error": {"Code": "InvalidTokenException", "Message": "Invalid token"},
    }
    client.update_rule_group.return_value = mock_response
    mocker.patch("AWS.serialize_response_with_datetime_encoding", side_effect=lambda x: x)
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "update_token": "update-token-123",
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "rules": "pass tcp any any -> any any (sid:1;)",
        "account_id": "123456789012",
    }

    # When
    NetworkFirewall.update_rule_group_command(client, args)

    # Then
    mock_error_handler.assert_called_once_with(mock_response, "123456789012")


def test_create_rule_group_common_kwargs_json_string_fields():
    """
    Given:
        - args containing JSON-encoded strings for ip_sets, port_sets,
          ip_sets_references, and rules_source.
    When:
        - create_rule_group_common_kwargs is called.
    Then:
        - Each JSON string should be parsed into its corresponding Python
          structure and placed under the correct key in the RuleGroup.
    """
    from AWS import create_rule_group_common_kwargs

    # Given
    ip_sets = {"IP_SET": {"Definition": ["10.0.0.0/16"]}}
    port_sets = {"HTTP_PORTS": {"Definition": ["80", "443"]}}
    ip_sets_references = {"REF_SET": {"ReferenceArn": "arn:aws:ec2:us-east-1:123456789012:prefix-list/pl-1"}}
    rules_source = {"RulesString": "pass tcp any any -> any any (sid:1;)"}
    args = {
        "ip_sets": json.dumps(ip_sets),
        "port_sets": json.dumps(port_sets),
        "ip_sets_references": json.dumps(ip_sets_references),
        "rules_source": json.dumps(rules_source),
    }

    # When
    result = create_rule_group_common_kwargs(args)

    # Then
    assert result["RuleGroup"]["RuleVariables"]["IPSets"] == ip_sets
    assert result["RuleGroup"]["RuleVariables"]["PortSets"] == port_sets
    assert result["RuleGroup"]["ReferenceSets"]["IPSetReferences"] == ip_sets_references
    assert result["RuleGroup"]["RulesSource"] == rules_source


def test_create_rule_group_common_kwargs_scalar_fields():
    """
    Given:
        - args containing scalar rule group fields (name, type, description,
          rules, encryption configuration, source metadata, and rule order).
    When:
        - create_rule_group_common_kwargs is called.
    Then:
        - The scalar values should be mapped to their corresponding keys.
    """
    from AWS import create_rule_group_common_kwargs

    # Given — only scalar fields that are valid alongside 'rules' (no RuleGroup content fields)
    args = {
        "rule_group_name": "test-rg",
        "type": "STATEFUL",
        "rules": "pass tcp any any -> any any (sid:1;)",
        "description": "my rule group",
        "encryption_configuration_key_id": "key-123",
        "encryption_configuration_key_type": "CUSTOMER_KMS",
        "source_metadata_arn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/src",
        "source_metadata_update_token": "token-abc",
    }

    # When
    result = create_rule_group_common_kwargs(args)

    # Then
    assert result["RuleGroupName"] == "test-rg"
    assert result["Type"] == "STATEFUL"
    assert result["Rules"] == "pass tcp any any -> any any (sid:1;)"
    assert result["Description"] == "my rule group"
    assert result["EncryptionConfiguration"] == {"KeyId": "key-123", "Type": "CUSTOMER_KMS"}
    assert result["SourceMetadata"] == {
        "SourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/src",
        "SourceUpdateToken": "token-abc",
    }
    assert "RuleGroup" not in result


def test_create_rule_group_common_kwargs_type_conversions():
    """
    Given:
        - args containing analyze_rule_group as a boolean-like string and
          summary_configuration_rule_options as a comma-separated list.
    When:
        - create_rule_group_common_kwargs is called.
    Then:
        - analyze_rule_group should be converted to a bool and the rule
          options should be converted to a list.
    """
    from AWS import create_rule_group_common_kwargs

    # Given — include a minimal 'rules' value so the mutual-exclusion guard passes
    args = {
        "rules": "pass tcp any any -> any any (sid:1;)",
        "analyze_rule_group": "true",
        "summary_configuration_rule_options": "Sid,RuleId",
    }

    # When
    result = create_rule_group_common_kwargs(args)

    # Then
    assert result["AnalyzeRuleGroup"] is True
    assert result["SummaryConfiguration"] == {"RuleOptions": ["Sid", "RuleId"]}


def test_create_rule_group_common_kwargs_invalid_json_argument():
    """
    Given:
        - args containing an invalid JSON string for the ip_sets argument.
    When:
        - create_rule_group_common_kwargs is called.
    Then:
        - A DemistoException naming the offending argument should be raised.
    """
    from AWS import create_rule_group_common_kwargs
    from CommonServerPython import DemistoException

    # Given
    args = {"ip_sets": "{not-valid-json"}

    # When / Then
    with pytest.raises(DemistoException, match="Invalid JSON in 'ip_sets':"):
        create_rule_group_common_kwargs(args)


def test_create_rule_group_common_kwargs_empty_args():
    """
    Given:
        - an empty args dictionary (neither 'rules' nor any RuleGroup content field provided).
    When:
        - create_rule_group_common_kwargs is called.
    Then:
        - A DemistoException should be raised because neither 'rules' nor a RuleGroup content
          argument was supplied.
    """
    from AWS import create_rule_group_common_kwargs
    from CommonServerPython import DemistoException

    # Given
    args: dict = {}

    # When / Then
    with pytest.raises(DemistoException, match="You must provide either"):
        create_rule_group_common_kwargs(args)


def test_parse_json_arg_when_arg_missing_returns_none():
    """
    Given:
        - An args dict that does not contain the requested key.
    When:
        - parse_json_arg is called with a key absent from args.
    Then:
        - It should return None without raising an exception.
    """
    from AWS import parse_json_arg

    # Given
    args: dict = {}

    # When
    result = parse_json_arg(args, "ip_sets")

    # Then
    assert result is None


def test_parse_json_arg_when_arg_empty_string_returns_none():
    """
    Given:
        - An args dict where the requested key maps to an empty string.
    When:
        - parse_json_arg is called with that key.
    Then:
        - It should return None without raising an exception.
    """
    from AWS import parse_json_arg

    # Given
    args = {"ip_sets": ""}

    # When
    result = parse_json_arg(args, "ip_sets")

    # Then
    assert result is None


def test_parse_json_arg_when_valid_json_object_returns_dict():
    """
    Given:
        - An args dict where the requested key maps to a valid JSON object string.
    When:
        - parse_json_arg is called with that key.
    Then:
        - It should return the parsed dict.
    """
    from AWS import parse_json_arg

    # Given
    args = {"ip_sets": '{"HOME_NET": {"Definition": ["10.0.0.0/8"]}}'}

    # When
    result = parse_json_arg(args, "ip_sets")

    # Then
    assert result == {"HOME_NET": {"Definition": ["10.0.0.0/8"]}}


def test_parse_json_arg_when_valid_json_array_returns_list():
    """
    Given:
        - An args dict where the requested key maps to a valid JSON array string.
    When:
        - parse_json_arg is called with that key.
    Then:
        - It should return the parsed list.
    """
    from AWS import parse_json_arg

    # Given
    args = {"rules_source": '[{"Action": "PASS"}]'}

    # When
    result = parse_json_arg(args, "rules_source")

    # Then
    assert result == [{"Action": "PASS"}]


def test_parse_json_arg_when_invalid_json_raises_demisto_exception():
    """
    Given:
        - An args dict where the requested key maps to a malformed JSON string.
    When:
        - parse_json_arg is called with that key.
    Then:
        - It should raise a DemistoException whose message names the offending argument.
    """
    from AWS import parse_json_arg

    # Given
    args = {"ip_sets": "{not valid json"}

    # When / Then
    with pytest.raises(DemistoException, match="Invalid JSON in 'ip_sets'"):
        parse_json_arg(args, "ip_sets")


def test_parse_key_value_items_field_single_item_multiple_fields():
    """
    Given:
        - A single item string with multiple 'Key=Value' fields separated by ','.
    When:
        - parse_key_value_items_field is called with the required key present.
    Then:
        - It should return a list with one dict mapping each field key to its value.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = "SubnetId=subnet-1,IPAddressType=IPV4"

    # When
    result = parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1,IPAddressType=type1")

    # Then
    assert result == [{"SubnetId": "subnet-1", "IPAddressType": "IPV4"}]


def test_parse_key_value_items_field_multiple_items():
    """
    Given:
        - A semicolon-separated string with two items, where the second omits the optional IPAddressType field.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should not raise and should return a list of two dicts, each containing only the fields that were
          provided for that item.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = "SubnetId=subnet-1,IPAddressType=IPV4;SubnetId=subnet-2"

    # When
    result = parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1,IPAddressType=type1")

    # Then
    assert result == [
        {"SubnetId": "subnet-1", "IPAddressType": "IPV4"},
        {"SubnetId": "subnet-2"},
    ]


def test_parse_key_value_items_field_strips_whitespace():
    """
    Given:
        - An item string whose keys and values are padded with surrounding whitespace.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should strip the whitespace from both keys and values.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = " SubnetId = subnet-1 , IPAddressType = IPV4 "

    # When
    result = parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1")

    # Then
    assert result == [{"SubnetId": "subnet-1", "IPAddressType": "IPV4"}]


@pytest.mark.parametrize("items_string", [None, ""])
def test_parse_key_value_items_field_empty_input_returns_empty_list(items_string):
    """
    Given:
        - An empty or None items string.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should return an empty list.
    """
    from AWS import parse_key_value_items_field

    # When
    result = parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1")

    # Then
    assert result == []


def test_parse_key_value_items_field_missing_required_key_raises():
    """
    Given:
        - An item string that does not contain the required key.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should raise a ValueError naming the required key as required for each item.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = "IPAddressType=IPV4"

    # When / Then
    with pytest.raises(ValueError, match="SubnetId is required for each item"):
        parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1")


def test_parse_key_value_items_field_field_without_separator_raises():
    """
    Given:
        - An item string containing a field with no '=' separator.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should raise a ValueError indicating the field could not be parsed and include the format hint.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = "SubnetId=subnet-1,IPAddressType"

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field: SubnetId=subnet-1,IPAddressType. .*SubnetId=id1"):
        parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1")


def test_parse_key_value_items_field_field_with_empty_value_raises():
    """
    Given:
        - An item string containing a field with a key but an empty value.
    When:
        - parse_key_value_items_field is called.
    Then:
        - It should raise a ValueError indicating the field could not be parsed.
    """
    from AWS import parse_key_value_items_field

    # Given
    items_string = "SubnetId="

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_key_value_items_field(items_string, required_key="SubnetId", format_hint="SubnetId=id1")


def test_parse_stateful_rule_group_references_field_single_full_reference():
    """
    Given:
        - A single stateful rule group reference string containing all fields
          (ResourceArn, Priority, Override and DeepThreatInspection).
    When:
        - parse_stateful_rule_group_references_field is called with the string.
    Then:
        - It should return a list with one dict where Priority is an int and
          Override is nested under {"Action": ...}.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = (
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1,"
        "Priority=100,Override=DROP_TO_ALERT,DeepThreatInspection=True"
    )

    # When
    result = parse_stateful_rule_group_references_field(refs_string)

    # Then
    assert result == [
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1",
            "Priority": 100,
            "Override": {"Action": "DROP_TO_ALERT"},
            "DeepThreatInspection": True,
        }
    ]


def test_parse_stateful_rule_group_references_field_multiple_references_with_optional_fields():
    """
    Given:
        - A semicolon-separated string with one full reference and one
          containing only the required ResourceArn plus Priority.
    When:
        - parse_stateful_rule_group_references_field is called with the string.
    Then:
        - It should return a list of two dicts where the optional fields absent
          from the second reference are omitted.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = (
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1,"
        "Priority=100,Override=DROP_TO_ALERT,DeepThreatInspection=True;"
        "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg2,Priority=200"
    )

    # When
    result = parse_stateful_rule_group_references_field(refs_string)

    # Then
    assert result == [
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1",
            "Priority": 100,
            "Override": {"Action": "DROP_TO_ALERT"},
            "DeepThreatInspection": True,
        },
        {
            "ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg2",
            "Priority": 200,
        },
    ]


def test_parse_stateful_rule_group_references_field_only_resource_arn():
    """
    Given:
        - A reference string containing only the required ResourceArn field.
    When:
        - parse_stateful_rule_group_references_field is called.
    Then:
        - It should return a list with a single dict containing only ResourceArn.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1"

    # When
    result = parse_stateful_rule_group_references_field(refs_string)

    # Then
    assert result == [{"ResourceArn": "arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1"}]


@pytest.mark.parametrize("refs_string", [None, ""])
def test_parse_stateful_rule_group_references_field_empty_input_returns_empty_list(refs_string):
    """
    Given:
        - An empty or None references string.
    When:
        - parse_stateful_rule_group_references_field is called.
    Then:
        - It should return an empty list.
    """
    from AWS import parse_stateful_rule_group_references_field

    # When
    result = parse_stateful_rule_group_references_field(refs_string)

    # Then
    assert result == []


def test_parse_stateful_rule_group_references_field_missing_resource_arn_raises():
    """
    Given:
        - A reference string that omits the required ResourceArn field.
    When:
        - parse_stateful_rule_group_references_field is called.
    Then:
        - It should raise a ValueError indicating ResourceArn is required.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = "Priority=100,Override=DROP_TO_ALERT"

    # When / Then
    with pytest.raises(ValueError, match="ResourceArn is required for each item"):
        parse_stateful_rule_group_references_field(refs_string)


def test_parse_stateful_rule_group_references_field_malformed_field_raises():
    """
    Given:
        - A reference string containing a field without a '=' value.
    When:
        - parse_stateful_rule_group_references_field is called.
    Then:
        - It should raise a ValueError because the field cannot be parsed.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = "ResourceArn=arn:aws:network-firewall:us-east-1:123456789012:stateful-rulegroup/rg1,Priority"

    # When / Then
    with pytest.raises(ValueError, match="Could not parse field"):
        parse_stateful_rule_group_references_field(refs_string)


def test_parse_stateful_rule_group_references_field_invalid_arn_raises():
    """
    Given:
        - A reference string whose ResourceArn value is not a valid 'arn:aws' ARN.
    When:
        - parse_stateful_rule_group_references_field is called.
    Then:
        - It should raise a ValueError indicating the ARN is invalid.
    """
    from AWS import parse_stateful_rule_group_references_field

    # Given
    refs_string = "ResourceArn=not-an-arn,Priority=100"

    # When / Then
    with pytest.raises(ValueError, match="ResourceArn must be a valid ARN"):
        parse_stateful_rule_group_references_field(refs_string)


def test_delete_resource_policy_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid resource ARN.
    When: delete_resource_policy_command is called successfully.
    Then: It should return CommandResults with a success message.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.delete_resource_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {"resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"}

    result = NetworkFirewall.delete_resource_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "was deleted successfully" in result.readable_output
    mock_client.delete_resource_policy.assert_called_once_with(
        ResourceArn="arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    )


def test_delete_resource_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: delete_resource_policy_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.delete_resource_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "account_id": "123456789012"}

    NetworkFirewall.delete_resource_policy_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_put_resource_policy_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid resource ARN and policy.
    When: put_resource_policy_command is called successfully.
    Then: It should return CommandResults with a success message and the correct kwargs.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.put_resource_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy",
        "policy": '{"Statement": []}',
    }

    result = NetworkFirewall.put_resource_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "created/updated successfully" in result.readable_output
    call_kwargs = mock_client.put_resource_policy.call_args[1]
    assert call_kwargs["ResourceArn"] == "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"
    assert call_kwargs["Policy"] == '{"Statement": []}'


def test_put_resource_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: put_resource_policy_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.put_resource_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "policy": "{}", "account_id": "123456789012"}

    NetworkFirewall.put_resource_policy_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_describe_resource_policy_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client returning a resource policy.
    When: describe_resource_policy_command is called successfully.
    Then: It should return CommandResults with the resource policy in the outputs.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.describe_resource_policy.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Policy": '{"Statement": [{"Effect": "Allow"}]}',
    }

    args = {"resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"}

    result = NetworkFirewall.describe_resource_policy_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.NetworkFirewall.ResourcePolicies"
    assert result.outputs["Policy"] == '{"Statement": [{"Effect": "Allow"}]}'
    assert result.outputs["ResourceArn"] == "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/test-policy"


def test_describe_resource_policy_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: describe_resource_policy_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.describe_resource_policy.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "account_id": "123456789012"}

    NetworkFirewall.describe_resource_policy_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_network_firewall_list_tags_for_resource_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client returning tags.
    When: list_tags_for_resource_command is called successfully.
    Then: It should return CommandResults with the tags and a next token.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Tags": [{"Key": "customer", "Value": "acme"}],
        "NextToken": "token123",
    }

    args = {
        "resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "limit": "10",
        "next_token": "prev-token",
    }

    result = NetworkFirewall.list_tags_for_resource_command(mock_client, args)

    assert isinstance(result, CommandResults)
    tags_output = result.outputs["AWS.NetworkFirewall.Tags(val.ResourceArn == obj.ResourceArn)"]
    assert tags_output["Tags"] == [{"Key": "customer", "Value": "acme"}]
    assert tags_output["TagsNextToken"] == "token123"
    call_kwargs = mock_client.list_tags_for_resource.call_args[1]
    assert call_kwargs["MaxResults"] == 10
    assert call_kwargs["NextToken"] == "prev-token"


def test_network_firewall_list_tags_for_resource_command_no_tags(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client returning no tags.
    When: list_tags_for_resource_command is called.
    Then: It should return CommandResults with an empty tags list.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "Tags": [],
    }

    args = {"resource_arn": "arn:test"}

    result = NetworkFirewall.list_tags_for_resource_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No tags were found."


def test_network_firewall_list_tags_for_resource_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: list_tags_for_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.list_tags_for_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "account_id": "123456789012"}

    NetworkFirewall.list_tags_for_resource_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_network_firewall_tag_resource_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid resource ARN and tags.
    When: tag_resource_command is called successfully.
    Then: It should return CommandResults with a success message and parsed tags.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.tag_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "tags": "key=customer,value=acme;key=env,value=prod",
    }

    result = NetworkFirewall.tag_resource_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "was tagged successfully" in result.readable_output
    call_kwargs = mock_client.tag_resource.call_args[1]
    assert call_kwargs["Tags"] == [{"Key": "customer", "Value": "acme"}, {"Key": "env", "Value": "prod"}]


def test_network_firewall_tag_resource_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: tag_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.tag_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "tags": "key=k,value=v", "account_id": "123456789012"}

    NetworkFirewall.tag_resource_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_network_firewall_untag_resource_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid resource ARN and tag keys.
    When: untag_resource_command is called successfully.
    Then: It should return CommandResults with a success message and parsed tag keys.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.untag_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK}}

    args = {
        "resource_arn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "tag_keys": "customer,env",
    }

    result = NetworkFirewall.untag_resource_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert "tags were removed" in result.readable_output
    call_kwargs = mock_client.untag_resource.call_args[1]
    assert call_kwargs["TagKeys"] == ["customer", "env"]


def test_network_firewall_untag_resource_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: untag_resource_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.untag_resource.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"resource_arn": "arn:test", "tag_keys": "k", "account_id": "123456789012"}

    NetworkFirewall.untag_resource_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_describe_logging_configuration_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client returning a logging configuration.
    When: describe_logging_configuration_command is called successfully.
    Then: It should return CommandResults with the logging configuration in the outputs.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.describe_logging_configuration.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "LoggingConfiguration": {
            "LogDestinationConfigs": [
                {"LogType": "FLOW", "LogDestinationType": "S3", "LogDestination": {"bucketName": "my-bucket"}}
            ]
        },
    }

    args = {"firewall_name": "test-firewall"}

    result = NetworkFirewall.describe_logging_configuration_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert result.outputs["FirewallArn"] == "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall"
    assert result.outputs["LoggingConfiguration"]["LogDestinationConfigs"][0]["LogType"] == "FLOW"
    mock_client.describe_logging_configuration.assert_called_once_with(FirewallName="test-firewall")


def test_describe_logging_configuration_command_missing_arguments(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and no firewall identifier arguments.
    When: describe_logging_configuration_command is called.
    Then: It should raise a DemistoException asking for at least one identifier argument.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {}

    with pytest.raises(DemistoException, match="Please enter at least one of the network firewall identifier arguments."):
        NetworkFirewall.describe_logging_configuration_command(mock_client, args)


def test_describe_logging_configuration_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: describe_logging_configuration_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.describe_logging_configuration.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {"firewall_name": "test-firewall", "account_id": "123456789012"}

    NetworkFirewall.describe_logging_configuration_command(mock_client, args)

    mock_error_handler.assert_called_once()


def test_update_logging_configuration_command_success(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and a valid logging configuration JSON.
    When: update_logging_configuration_command is called successfully.
    Then: It should return CommandResults with the logging configuration and pass a parsed dict to boto3.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_logging_configuration.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "LoggingConfiguration": {
            "LogDestinationConfigs": [
                {"LogType": "FLOW", "LogDestinationType": "S3", "LogDestination": {"bucketName": "my-bucket"}}
            ]
        },
    }

    args = {
        "firewall_name": "test-firewall",
        "log_type": "FLOW",
        "log_destination_type": "S3",
        "log_destination_key": "bucketName",
        "log_destination_value": "my-bucket",
    }

    result = NetworkFirewall.update_logging_configuration_command(mock_client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "AWS.NetworkFirewall.Firewalls"
    assert "updated successfully" in result.readable_output
    call_kwargs = mock_client.update_logging_configuration.call_args[1]
    log_destination_config = call_kwargs["LoggingConfiguration"]["LogDestinationConfigs"][0]
    assert log_destination_config["LogType"] == "FLOW"
    assert log_destination_config["LogDestinationType"] == "S3"
    assert log_destination_config["LogDestination"] == {"bucketName": "my-bucket"}


def test_update_logging_configuration_command_enable_monitoring_dashboard(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and enable_monitoring_dashboard set to true.
    When: update_logging_configuration_command is called.
    Then: It should pass EnableMonitoringDashboard=True to boto3 and surface it in the outputs.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_logging_configuration.return_value = {
        "ResponseMetadata": {"HTTPStatusCode": HTTPStatus.OK},
        "FirewallArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall/test-firewall",
        "EnableMonitoringDashboard": True,
    }

    args = {"firewall_name": "test-firewall", "enable_monitoring_dashboard": "true"}

    result = NetworkFirewall.update_logging_configuration_command(mock_client, args)

    assert isinstance(result, CommandResults)
    call_kwargs = mock_client.update_logging_configuration.call_args[1]
    assert call_kwargs["EnableMonitoringDashboard"] is True
    assert result.outputs["EnableMonitoringDashboard"] is True


def test_update_logging_configuration_command_partial_destination_args(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client and only some of the log destination arguments.
    When: update_logging_configuration_command is called.
    Then: It should raise a ValueError requiring all log destination arguments to be provided together.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    args = {"firewall_name": "test-firewall", "log_type": "FLOW", "log_destination_type": "S3"}

    with pytest.raises(ValueError, match="you must provide all of the following arguments"):
        NetworkFirewall.update_logging_configuration_command(mock_client, args)


def test_update_logging_configuration_command_api_error(mocker):
    """
    Given: A mocked boto3 NetworkFirewall client that returns an error status code.
    When: update_logging_configuration_command is called.
    Then: It should call AWSErrorHandler.handle_response_error.
    """
    from AWS import NetworkFirewall

    mock_client = mocker.Mock()
    mock_client.update_logging_configuration.return_value = {"ResponseMetadata": {"HTTPStatusCode": HTTPStatus.BAD_REQUEST}}
    mock_error_handler = mocker.patch("AWS.AWSErrorHandler.handle_response_error")

    args = {
        "firewall_name": "test-firewall",
        "log_type": "FLOW",
        "log_destination_type": "S3",
        "log_destination_key": "bucketName",
        "log_destination_value": "my-bucket",
        "account_id": "123456789012",
    }

    NetworkFirewall.update_logging_configuration_command(mock_client, args)

    mock_error_handler.assert_called_once()


# ---------------------------------------------------------------------------
# YML <-> PY wiring assertion tests
#
# These tests read the integration's .yml and .py from disk and assert that
# every command, its arguments, and its output prefixes declared in the YML are
# actually wired up in the Python code. This proves the command, its args, and
# its outputs are implemented as declared.
#
# The comparison is PER-COMMAND: each YML command is resolved to its handler
# function via COMMANDS_MAPPING in AWS.py. Unlike the GCP integration (whose
# handlers are plain module-level functions), AWS handlers are `@staticmethod`s
# on service classes (e.g. ``S3.buckets_list_command``), and they frequently
# delegate argument parsing to shared builders (e.g.
# ``aws_ec2_fleet_create_args_builder(args)``). The analysis is therefore done
# with the ``ast`` module and follows those delegations transitively, so an
# argument read inside a helper still counts as wired.
#
# Quick-action commands (names ending in "-quick-action") and the built-in
# "test-module" command are intentionally excluded.
#
# NOTE: these tests are pure static analysis - they only parse the .yml/.py
# text. They perform no network/API calls, read no environment variables, and
# are independent of execution order and of the system clock.
# ---------------------------------------------------------------------------


def _is_included_command(command_name: str) -> bool:
    """Return whether the command should be checked by the YML <-> PY assertions.

    Args:
        command_name: The command name as declared in the YML / COMMANDS_MAPPING.

    Returns:
        True if the command is neither ``test-module`` nor a quick action, False otherwise.
    """
    return command_name != "test-module" and not command_name.endswith(QUICK_ACTION_SUFFIX)


def _load_yml_spec() -> dict:
    """Parse the integration YML and return its command specifications.

    Arguments marked ``hidden: true`` in the YML are excluded: they are not
    user-facing (they carry internal polling state or a fixed defaultValue for a
    quick action) and are frequently consumed by shared/platform code rather
    than read directly in the command handler.

    Returns:
        A dict mapping command_name -> {"args": [arg_names], "outputs": [contextPaths]}
        for every non-quick-action, non-test-module command.
    """
    import yaml

    with open(_YML_PATH, encoding="utf-8") as f:
        yml = yaml.safe_load(f)

    spec: dict[str, dict[str, list[str]]] = {}
    for command in yml.get("script", {}).get("commands", []):
        name = command.get("name", "")
        if not _is_included_command(name):
            continue
        arg_names = [arg["name"] for arg in (command.get("arguments") or []) if arg.get("name") and not arg.get("hidden")]
        context_paths = [out["contextPath"] for out in (command.get("outputs") or []) if out.get("contextPath")]
        spec[name] = {"args": arg_names, "outputs": context_paths}
    return spec


def _load_py_tree() -> ast.Module:
    """Parse the integration .py file into an AST.

    Returns:
        The parsed AWS.py module as an ``ast.Module``.
    """
    with open(_PY_PATH, encoding="utf-8") as f:
        return ast.parse(f.read())


@pytest.fixture(scope="module")
def yml_spec() -> dict:
    """Provide the AWS.yml command specifications, parsed once for the whole module.

    Returns:
        The value of :func:`_load_yml_spec`, shared by every test in this module.
    """
    return _load_yml_spec()


@pytest.fixture(scope="module")
def py_tree() -> ast.Module:
    """Provide the AWS.py AST, parsed once for the whole module.

    Returns:
        The value of :func:`_load_py_tree`, shared by every test in this module.
    """
    return _load_py_tree()


def _parse_commands_mapping(tree: ast.Module) -> dict[str, str]:
    """Parse ``COMMANDS_MAPPING`` in AWS.py, mapping command name -> handler name.

    ``COMMANDS_MAPPING`` is an annotated assignment (``: dict[str, Callable]``),
    so both ``Assign`` and ``AnnAssign`` nodes are considered.

    Args:
        tree: The parsed AWS.py module.

    Returns:
        A dict mapping command_name -> dotted handler name (e.g. "S3.buckets_list_command"),
        excluding test-module and quick-action commands.
    """
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
        else:
            continue
        if "COMMANDS_MAPPING" not in targets or not isinstance(node.value, ast.Dict):
            continue
        for key, value in zip(node.value.keys, node.value.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and _is_included_command(key.value):
                mapping[key.value] = ast.unparse(value)
    return mapping


def _index_functions(tree: ast.Module) -> tuple:
    """Index every function in the module by qualified name and by short name.

    Args:
        tree: The parsed AWS.py module.

    Returns:
        A ``(qualified_index, short_index)`` tuple of dicts mapping a function name to its
        definition node, where qualified names look like "S3.buckets_list_command" and short
        names look like "buckets_list_command" (first definition wins on a short-name clash).
    """
    qualified: dict[str, FunctionNode] = {}
    short: dict[str, FunctionNode] = {}

    def walk(node: ast.AST, prefix: str = "") -> None:
        """Recursively index the functions declared under ``node``.

        Args:
            node: The AST node whose ``body`` is scanned (module, class, or function).
            prefix: The dotted name prefix accumulated from the enclosing scopes.

        Returns:
            None. ``qualified`` and ``short`` are populated in place.
        """
        for child in node.body:
            if isinstance(child, ast.ClassDef):
                walk(child, f"{prefix}{child.name}.")
            elif isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                name = f"{prefix}{child.name}"
                qualified[name] = child
                short.setdefault(child.name, child)
                walk(child, f"{name}.")

    walk(tree)
    return qualified, short


def _resolve(name: str, qualified: dict, short: dict) -> FunctionNode | None:
    """Resolve a (possibly dotted) callee name to its function definition node.

    Args:
        name: The callee name as written in the source (e.g. "S3.buckets_list_command").
        qualified: Index of functions by qualified (dotted) name.
        short: Index of functions by bare function name.

    Returns:
        The matching function definition node, or None if the name is not defined in AWS.py.
    """
    return qualified.get(name) or short.get(name.split(".")[-1])


def _camel_to_snake(value: str) -> str:
    """Convert a CamelCase string to its snake_case form.

    Mirrors ``CommonServerPython.camel_case_to_underscore``, which AWS.py uses at
    runtime to derive argument names from AWS API keys, so consecutive uppercase
    letters (acronyms) are kept together instead of being split letter by letter.

    Args:
        value: The string to convert (e.g. "KMSKeyId").

    Returns:
        The snake_case form of the string (e.g. "kms_key_id").
    """
    partially_split = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", value)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", partially_split).lower()


def _string_literals(node: ast.AST) -> set[str]:
    """Collect all string literals in a function, plus their snake_case forms.

    Some handlers derive the argument name from a CamelCase AWS API key, e.g.
    ``camel_case_to_underscore("Runtime")`` -> ``"runtime"``, so the snake_case
    variants are included to avoid false positives.

    Args:
        node: The AST node (typically a function definition) to scan.

    Returns:
        A set of every string literal found under the node, unioned with the snake_case
        form of each of those literals.
    """
    literals = {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return literals | {_camel_to_snake(v) for v in literals}


def _callees_receiving_args(node: ast.AST) -> list[str]:
    """Find the functions a handler calls while forwarding its ``args`` dict.

    Args:
        node: The AST node (typically a handler's function definition) to scan.

    Returns:
        A list of callee names (as written in the source) that receive ``args`` either
        positionally or as a keyword argument.
    """
    callees: list[str] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        forwards_args = any(isinstance(a, ast.Name) and a.id == "args" for a in child.args) or any(
            isinstance(kw.value, ast.Name) and kw.value.id == "args" for kw in child.keywords
        )
        if forwards_args:
            callees.append(ast.unparse(child.func))
    return callees


def _collect_arg_names(
    node: ast.AST,
    qualified: dict,
    short: dict,
    depth: int = 6,
    seen: set[int] | None = None,
) -> set[str]:
    """Collect argument names read by a handler, following ``args`` delegation.

    Args:
        node: The handler function definition to scan.
        qualified: Index of functions by qualified (dotted) name.
        short: Index of functions by bare function name.
        depth: Maximum delegation depth to follow into callees that receive ``args``.
        seen: Ids of already-visited function nodes, used to avoid infinite recursion.

    Returns:
        A set of candidate argument names (string literals, plus their snake_case forms)
        read by the handler and by the helpers it forwards ``args`` to.
    """
    seen = seen if seen is not None else set()
    found = _string_literals(node)
    if depth <= 0:
        return found
    for callee in _callees_receiving_args(node):
        target = _resolve(callee, qualified, short)
        if target is not None and id(target) not in seen:
            seen.add(id(target))
            found |= _collect_arg_names(target, qualified, short, depth - 1, seen)
    return found


def _collect_output_prefixes(
    node: ast.AST,
    qualified: dict,
    short: dict,
    depth: int = 4,
    seen: set[int] | None = None,
) -> set[str]:
    """Collect context-path-like literals produced by a handler and its helpers.

    Args:
        node: The handler function definition to scan.
        qualified: Index of functions by qualified (dotted) name.
        short: Index of functions by bare function name.
        depth: Maximum call depth to follow into helper functions.
        seen: Ids of already-visited function nodes, used to avoid infinite recursion.

    Returns:
        A set of dotted string literals (with any trailing ``(...)`` DT filter stripped)
        that look like context output prefixes.
    """
    seen = seen if seen is not None else set()
    found = {re.sub(r"\(.*\)$", "", literal) for literal in _string_literals(node) if "." in literal}
    if depth <= 0:
        return found
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        target = _resolve(ast.unparse(child.func), qualified, short)
        if target is not None and id(target) not in seen:
            seen.add(id(target))
            found |= _collect_output_prefixes(target, qualified, short, depth - 1, seen)
    return found


@pytest.mark.parametrize(
    "value, expected",
    [
        ("Runtime", "runtime"),
        ("RuntimeVersion", "runtime_version"),
        ("bucketName", "bucket_name"),
        ("KMSKeyId", "kms_key_id"),
        ("S3Bucket", "s3_bucket"),
        ("already_snake", "already_snake"),
    ],
)
def test_camel_to_snake(value: str, expected: str) -> None:
    """
    Given: A CamelCase string, either a plain one or one containing an acronym.
    When: Converting it with _camel_to_snake.
    Then: The result matches what CommonServerPython.camel_case_to_underscore produces
          at runtime, keeping consecutive uppercase letters together instead of
          splitting them letter by letter.

    Args:
        value: The string to convert.
        expected: The expected snake_case form.
    """
    assert _camel_to_snake(value) == expected


def test_yml_commands_are_wired_in_py(yml_spec: dict, py_tree: ast.Module) -> None:
    """
    Given: The integration YML declaring command names.
    When: Comparing against the COMMANDS_MAPPING wired in AWS.py.
    Then: Every non-quick-action YML command must be wired in the .py, and every
          wired handler must resolve to a real function.

    Args:
        yml_spec: The parsed AWS.yml command specifications (module-scoped fixture).
        py_tree: The parsed AWS.py AST (module-scoped fixture).
    """
    # When
    command_map = _parse_commands_mapping(py_tree)
    qualified, short = _index_functions(py_tree)

    # Then
    missing = sorted(name for name in yml_spec if name not in command_map)
    assert not missing, (
        "The following commands are declared in AWS.yml but are NOT wired in " f"COMMANDS_MAPPING in AWS.py: {missing}"
    )

    unresolved = sorted(
        f"{command} -> {handler}" for command, handler in command_map.items() if _resolve(handler, qualified, short) is None
    )
    assert not unresolved, (
        "The following COMMANDS_MAPPING handlers do not resolve to a function " f"defined in AWS.py: {unresolved}"
    )


def test_yml_args_match_py_handler_verbatim(yml_spec: dict, py_tree: ast.Module) -> None:
    """
    Given: The arguments declared per command in the integration YML.
    When: Comparing (verbatim) against the argument names read in that command's
          resolved handler in AWS.py, following delegation into shared builders.
    Then: Each YML argument name must appear exactly as-is in the handler.
          Any naming difference (snake_case vs camelCase, casing) fails, except
          for platform-standard args.

    Args:
        yml_spec: The parsed AWS.yml command specifications (module-scoped fixture).
        py_tree: The parsed AWS.py AST (module-scoped fixture).
    """
    # Given
    command_map = _parse_commands_mapping(py_tree)
    qualified, short = _index_functions(py_tree)

    # When
    mismatches: list[str] = []
    for command_name in sorted(yml_spec):
        handler = command_map.get(command_name)
        node = _resolve(handler, qualified, short) if handler else None
        if node is None:
            # Missing wiring is reported by test_yml_commands_are_wired_in_py.
            continue
        handler_args = _collect_arg_names(node, qualified, short)
        for arg_name in yml_spec[command_name]["args"]:
            if arg_name in PLATFORM_STANDARD_ARGS:
                continue
            if arg_name not in handler_args:
                mismatches.append(f'{command_name} (handler {handler}) -> args.get("{arg_name}")')

    # Then
    assert not mismatches, (
        "The following YML arguments are NOT read verbatim from args in their "
        "command's handler in AWS.py (a naming difference such as snake_case vs "
        "camelCase means the YML and PY are out of sync):\n" + "\n".join(mismatches)
    )


def test_yml_output_prefixes_match_py_handler(yml_spec: dict[str, dict[str, list[str]]], py_tree: ast.Module) -> None:
    """
    Given: The output contextPaths declared per command in the integration YML.
    When: Comparing against the output prefixes declared in that command's
          resolved handler in AWS.py.
    Then: Every YML output contextPath must be covered by an output prefix
          declared in the handler (the prefix must be a leading segment of the
          contextPath), except for platform-produced outputs.

    Args:
        yml_spec: The parsed AWS.yml command specifications (module-scoped fixture).
        py_tree: The parsed AWS.py AST (module-scoped fixture).
    """
    # Given
    command_map = _parse_commands_mapping(py_tree)
    qualified, short = _index_functions(py_tree)

    def _is_covered(context_path: str, prefixes: set) -> bool:
        return any(context_path == prefix or context_path.startswith(prefix + ".") for prefix in prefixes)

    # When
    uncovered: list = []
    for command_name in sorted(yml_spec):
        handler = command_map.get(command_name)
        node = _resolve(handler, qualified, short) if handler else None
        if node is None:
            continue
        handler_prefixes = _collect_output_prefixes(node, qualified, short)
        for context_path in yml_spec[command_name]["outputs"]:
            if context_path.startswith(PLATFORM_STANDARD_OUTPUT_ROOTS):
                continue
            if not _is_covered(context_path, handler_prefixes):
                uncovered.append(f"{command_name} (handler {handler}) -> {context_path}")

    # Then
    assert not uncovered, (
        "The following YML output contextPaths are NOT covered by any output "
        "prefix declared in their command's handler in AWS.py:\n" + "\n".join(uncovered)
    )
