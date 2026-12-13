from app.integrations.aws.client import AWSClientFactory


class AWSConnectionService:

    def __init__(self, region: str = "ap-south-1"):
        self.client_factory = AWSClientFactory(region=region)

    def verify_connection(self):
        sts = self.client_factory.create_sts_client()

        identity = sts.get_caller_identity()

        return {
            "connected": True,
            "account_id": identity.get("Account"),
            "user_arn": identity.get("Arn"),
            "user_id": identity.get("UserId"),
        }
