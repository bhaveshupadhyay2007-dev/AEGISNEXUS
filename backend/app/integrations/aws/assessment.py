from app.models.cloud_asset import CloudAsset
from app.models.security_finding import SecurityFinding


class AWSSecurityAssessmentService:

    RULES = {
        "EC2 Instance": [
            {
                "code": "AWS_EC2_PUBLIC_ACCESS",
                "key": "publicly_accessible",
                "expected": True,
                "severity": "HIGH",
                "title": "EC2 Instance Publicly Accessible",
                "description": "The EC2 instance is configured for public accessibility.",
                "remediation": "Restrict public access and allow only trusted network sources.",
            },
            {
                "code": "AWS_EC2_UNENCRYPTED_EBS",
                "key": "encrypted_ebs",
                "expected": False,
                "severity": "HIGH",
                "title": "EC2 EBS Volume Encryption Disabled",
                "description": "The EC2 instance has an EBS volume without encryption.",
                "remediation": "Enable EBS encryption using an appropriate KMS key.",
            },
            {
                "code": "AWS_EC2_OPEN_SSH",
                "key": "security_group_allows_ssh_from_anywhere",
                "expected": True,
                "severity": "CRITICAL",
                "title": "SSH Accessible From Anywhere",
                "description": "The EC2 security group allows SSH access from unrestricted sources.",
                "remediation": "Restrict SSH access to trusted IP addresses or private networks.",
            },
        ],
        "S3 Bucket": [
            {
                "code": "AWS_S3_PUBLIC_ACCESS",
                "key": "public_access",
                "expected": True,
                "severity": "CRITICAL",
                "title": "S3 Bucket Public Access Enabled",
                "description": "The S3 bucket is configured to allow public access.",
                "remediation": "Enable S3 Block Public Access and review bucket policies.",
            },
            {
                "code": "AWS_S3_ENCRYPTION_DISABLED",
                "key": "encryption_enabled",
                "expected": False,
                "severity": "HIGH",
                "title": "S3 Bucket Encryption Disabled",
                "description": "The S3 bucket does not have encryption enabled.",
                "remediation": "Enable default server-side encryption for the bucket.",
            },
            {
                "code": "AWS_S3_VERSIONING_DISABLED",
                "key": "versioning_enabled",
                "expected": False,
                "severity": "MEDIUM",
                "title": "S3 Bucket Versioning Disabled",
                "description": "The S3 bucket does not have versioning enabled.",
                "remediation": "Enable bucket versioning to improve recovery from accidental changes.",
            },
        ],
        "IAM User": [
            {
                "code": "AWS_IAM_MFA_DISABLED",
                "key": "mfa_enabled",
                "expected": False,
                "severity": "HIGH",
                "title": "IAM User MFA Disabled",
                "description": "The IAM user does not have multi-factor authentication enabled.",
                "remediation": "Enable MFA for the IAM user.",
            },
            {
                "code": "AWS_IAM_KEY_ROTATION_OVERDUE",
                "key": "access_key_rotation_overdue",
                "expected": True,
                "severity": "MEDIUM",
                "title": "IAM Access Key Rotation Overdue",
                "description": "The IAM user's access key rotation is overdue.",
                "remediation": "Rotate access keys and securely retire old credentials.",
            },
        ],
    }

    def __init__(self, db):
        self.db = db

    def assess(self):
        assets = (
            self.db.query(CloudAsset)
            .filter(CloudAsset.cloud_provider == "AWS")
            .filter(CloudAsset.status == "active")
            .all()
        )

        created = 0
        updated = 0
        assets_assessed = 0
        results = []

        for asset in assets:
            metadata = asset.metadata_json or {}
            security = metadata.get("security", {})
            rules = self.RULES.get(asset.resource_type, [])

            if not rules or not isinstance(security, dict) or not security:
                continue

            assets_assessed += 1

            for rule in rules:
                actual = security.get(rule["key"])

                if actual is None or actual != rule["expected"]:
                    continue

                finding = (
                    self.db.query(SecurityFinding)
                    .filter(SecurityFinding.asset_id == asset.id)
                    .filter(SecurityFinding.finding_code == rule["code"])
                    .first()
                )

                if finding:
                    finding.title = rule["title"]
                    finding.description = rule["description"]
                    finding.category = "CLOUD_SECURITY"
                    finding.severity = rule["severity"]
                    finding.remediation = rule["remediation"]
                    updated += 1
                    action = "updated"
                else:
                    finding = SecurityFinding(
                        asset_id=asset.id,
                        finding_code=rule["code"],
                        title=rule["title"],
                        description=rule["description"],
                        category="CLOUD_SECURITY",
                        severity=rule["severity"],
                        status="open",
                        remediation=rule["remediation"],
                    )
                    self.db.add(finding)
                    created += 1
                    action = "created"

                results.append({
                    "asset_id": asset.id,
                    "resource_name": asset.resource_name,
                    "finding_code": rule["code"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "action": action,
                })

        self.db.commit()

        return {
            "assessment_mode": "MOCK",
            "is_real_aws_assessment": False,
            "assets_assessed": assets_assessed,
            "assets_skipped": len(assets) - assets_assessed,
            "findings_created": created,
            "findings_updated": updated,
            "total_findings_processed": created + updated,
            "findings": results,
        }
