"""Cloud attack surface exposure analysis engine."""

from typing import Any


SEVERITY_POINTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 10,
    "LOW": 3,
}


class AttackSurfaceEngine:
    """Analyze cloud assets for known security exposure conditions."""

    RULES = {
        "EC2 Instance": [
            {
                "code": "ASM-EC2-001",
                "field": "publicly_accessible",
                "expected": True,
                "title": "Publicly Accessible EC2 Instance",
                "severity": "HIGH",
                "description": "The EC2 instance is publicly accessible.",
                "remediation": "Restrict public network access using approved security groups and network controls.",
            },
            {
                "code": "ASM-EC2-002",
                "field": "encrypted_ebs",
                "expected": False,
                "title": "Unencrypted EBS Storage",
                "severity": "HIGH",
                "description": "The EC2 instance has unencrypted EBS storage.",
                "remediation": "Enable EBS encryption and use approved encryption keys.",
            },
            {
                "code": "ASM-EC2-003",
                "field": "security_group_allows_ssh_from_anywhere",
                "expected": True,
                "title": "SSH Exposed to the Internet",
                "severity": "CRITICAL",
                "description": "SSH access is allowed from unrestricted network sources.",
                "remediation": "Restrict SSH access to approved trusted IP ranges or use a secure access gateway.",
            },
        ],
        "S3 Bucket": [
            {
                "code": "ASM-S3-001",
                "field": "public_access",
                "expected": True,
                "title": "Publicly Accessible S3 Bucket",
                "severity": "CRITICAL",
                "description": "The S3 bucket has public access enabled.",
                "remediation": "Block public access and review bucket policies and access controls.",
            },
            {
                "code": "ASM-S3-002",
                "field": "encryption_enabled",
                "expected": False,
                "title": "S3 Encryption Disabled",
                "severity": "HIGH",
                "description": "Default encryption is not enabled for the S3 bucket.",
                "remediation": "Enable server-side encryption using an approved encryption configuration.",
            },
            {
                "code": "ASM-S3-003",
                "field": "versioning_enabled",
                "expected": False,
                "title": "S3 Versioning Disabled",
                "severity": "MEDIUM",
                "description": "Bucket versioning is not enabled.",
                "remediation": "Enable versioning to improve recovery from accidental deletion or modification.",
            },
        ],
        "IAM User": [
            {
                "code": "ASM-IAM-001",
                "field": "mfa_enabled",
                "expected": False,
                "title": "IAM User MFA Disabled",
                "severity": "HIGH",
                "description": "Multi-factor authentication is not enabled for this IAM user.",
                "remediation": "Enable MFA and enforce multi-factor authentication for privileged access.",
            },
            {
                "code": "ASM-IAM-002",
                "field": "access_key_rotation_overdue",
                "expected": True,
                "title": "IAM Access Key Rotation Overdue",
                "severity": "MEDIUM",
                "description": "The IAM access key is marked as overdue for rotation.",
                "remediation": "Rotate the access key according to the organization's credential rotation policy.",
            },
        ],
    }

    @staticmethod
    def _get_value(asset: Any, field: str, default=None):
        if isinstance(asset, dict):
            return asset.get(field, default)
        return getattr(asset, field, default)

    @staticmethod
    def _normalize_resource_type(value: Any) -> str:
        return str(value or "").strip().lower()

    @classmethod
    def analyze_asset(cls, asset: Any) -> dict:
        """Analyze one active asset and return its detected exposures."""

        resource_type = cls._get_value(asset, "resource_type", "")
        normalized_type = cls._normalize_resource_type(resource_type)

        matching_type = next(
            (
                name
                for name in cls.RULES
                if cls._normalize_resource_type(name) == normalized_type
            ),
            None,
        )

        metadata = cls._get_value(asset, "metadata_json", None)

        if metadata is None:
            metadata = cls._get_value(asset, "metadata", {})

        if not isinstance(metadata, dict):
            metadata = {}

        security = metadata.get("security", {})

        if not isinstance(security, dict):
            security = {}

        exposures = []

        if matching_type:
            for rule in cls.RULES[matching_type]:
                actual_value = security.get(rule["field"])

                if actual_value is rule["expected"]:
                    exposures.append({
                        "finding_code": rule["code"],
                        "title": rule["title"],
                        "severity": rule["severity"],
                        "severity_points": SEVERITY_POINTS[rule["severity"]],
                        "description": rule["description"],
                        "remediation": rule["remediation"],
                        "evidence": {
                            "field": rule["field"],
                            "observed_value": actual_value,
                        },
                    })

        exposure_score = min(
            sum(item["severity_points"] for item in exposures),
            100,
        )

        if exposure_score >= 70:
            risk_level = "CRITICAL"
        elif exposure_score >= 40:
            risk_level = "HIGH"
        elif exposure_score >= 20:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "asset_id": cls._get_value(asset, "id"),
            "resource_id": cls._get_value(asset, "resource_id"),
            "resource_name": cls._get_value(asset, "resource_name"),
            "resource_type": resource_type,
            "cloud_provider": cls._get_value(asset, "cloud_provider"),
            "region": cls._get_value(asset, "region"),
            "exposure_count": len(exposures),
            "exposure_score": exposure_score,
            "risk_level": risk_level,
            "exposures": exposures,
        }

    @classmethod
    def analyze_assets(cls, assets: list) -> dict:
        """Analyze a collection of cloud assets."""

        active_assets = [
            asset
            for asset in assets
            if str(cls._get_value(asset, "status", "")).strip().lower()
            == "active"
        ]

        results = [
            cls.analyze_asset(asset)
            for asset in active_assets
        ]

        exposed_assets = [
            item for item in results
            if item["exposure_count"] > 0
        ]

        total_exposures = sum(
            item["exposure_count"] for item in results
        )

        total_exposure_points = sum(
            item["exposure_score"] for item in results
        )

        overall_score = (
            round(total_exposure_points / len(results), 2)
            if results else 0
        )

        severity_breakdown = {
            severity: sum(
                1
                for asset in results
                for exposure in asset["exposures"]
                if exposure["severity"] == severity
            )
            for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        }

        return {
            "module": "ATTACK_SURFACE_MANAGEMENT",
            "analysis_mode": "METADATA_BASED",
            "is_real_aws_scan": False,
            "summary": {
                "total_active_assets": len(results),
                "exposed_assets": len(exposed_assets),
                "unexposed_assets": len(results) - len(exposed_assets),
                "total_exposures": total_exposures,
                "overall_exposure_score": overall_score,
                "severity_breakdown": severity_breakdown,
            },
            "assets": results,
        }
