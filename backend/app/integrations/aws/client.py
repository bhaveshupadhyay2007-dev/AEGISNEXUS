import boto3

from botocore.config import Config


class AWSClientFactory:
    """Creates AWS SDK clients using the standard credential chain."""

    def __init__(self, region: str = "ap-south-1"):
        self.region = region

        self.config = Config(
            region_name=region,
            retries={
                "max_attempts": 3,
                "mode": "standard",
            },
        )

    def create_client(self, service_name: str):
        return boto3.client(
            service_name,
            region_name=self.region,
            config=self.config,
        )

    def create_sts_client(self):
        return self.create_client("sts")

    def create_ec2_client(self):
        return self.create_client("ec2")

    def create_s3_client(self):
        return self.create_client("s3")

    def create_iam_client(self):
        return self.create_client("iam")
