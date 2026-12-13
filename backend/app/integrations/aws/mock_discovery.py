from datetime import datetime, timezone


class AWSMockDiscoveryService:
    """Simulated AWS resource discovery for local security testing."""

    def discover_ec2_instances(self):
        return [
            {
                "resource_id": "i-aegisnexus001",
                "resource_type": "EC2 Instance",
                "resource_name": "aegisnexus-web-server",
                "region": "ap-south-1",
                "status": "active",
                "tags": {
                    "Environment": "Development",
                    "Project": "AEGISNEXUS",
                },
                "metadata": {
                    "instance_type": "t3.micro",
                    "discovery_source": "mock",
                    "security": {
                        "publicly_accessible": True,
                        "encrypted_ebs": False,
                        "security_group_allows_ssh_from_anywhere": True,
                    },
                },
            }
        ]

    def discover_s3_buckets(self):
        return [
            {
                "resource_id": "aegisnexus-mock-storage-001",
                "resource_type": "S3 Bucket",
                "resource_name": "aegisnexus-mock-storage",
                "region": "ap-south-1",
                "status": "active",
                "tags": {
                    "Environment": "Development",
                },
                "metadata": {
                    "discovery_source": "mock",
                    "security": {
                        "public_access": True,
                        "encryption_enabled": False,
                        "versioning_enabled": False,
                    },
                },
            }
        ]

    def discover_iam_users(self):
        return [
            {
                "resource_id": "aegisnexus-mock-iam-user-001",
                "resource_type": "IAM User",
                "resource_name": "aegisnexus-test-user",
                "region": "global",
                "status": "active",
                "tags": {
                    "Purpose": "Security Testing",
                },
                "metadata": {
                    "discovery_source": "mock",
                    "security": {
                        "mfa_enabled": False,
                        "access_key_rotation_overdue": True,
                    },
                },
            }
        ]

    def discover_all(self):
        resources = (
            self.discover_ec2_instances()
            + self.discover_s3_buckets()
            + self.discover_iam_users()
        )

        return {
            "cloud_provider": "AWS",
            "discovery_mode": "MOCK",
            "is_real_aws_scan": False,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
            "total_resources": len(resources),
            "resources": resources,
        }
