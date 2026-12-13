from unittest.mock import MagicMock, patch

from app.integrations.aws.connection import AWSConnectionService


def test_aws_connection_verification():
    service = AWSConnectionService()

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/test-user",
        "UserId": "AIDAEXAMPLE123",
    }

    with patch.object(
        service.client_factory,
        "create_sts_client",
        return_value=mock_sts,
    ):
        result = service.verify_connection()

    assert result["connected"] is True
    assert result["account_id"] == "123456789012"
    assert result["user_arn"].endswith("test-user")
    assert result["user_id"] == "AIDAEXAMPLE123"

    print("AWS CONNECTION MOCK TEST PASSED")
    print(result)


if __name__ == "__main__":
    test_aws_connection_verification()
