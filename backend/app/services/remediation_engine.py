from typing import Any


class RemediationIntelligenceEngine:
    """
    Generates explainable, metadata-aware remediation recommendations.

    This module creates recommendations and dry-run plans only.
    It does not connect to or modify cloud resources.
    """

    MODULE = "REMEDIATION_INTELLIGENCE"
    EXECUTION_MODE = "DRY_RUN_ONLY"

    RULES = [
        {
            "keys": ("ASM-EC2-001", "AWS_EC2_PUBLIC_ACCESS", "publicly_accessible"),
            "resource": "ec2",
            "title": "Restrict public network exposure",
            "action": "Review and restrict unnecessary public access to the EC2 instance.",
            "steps": [
                "Identify whether the instance genuinely requires public internet access.",
                "If public access is unnecessary, remove its public IP or place it behind an approved network boundary.",
                "Review associated security groups and network ACLs.",
                "Verify that required application access still works.",
            ],
            "risk_reduction": 30,
        },
        {
            "keys": ("ASM-EC2-002", "AWS_EC2_UNENCRYPTED_EBS", "encrypted_ebs"),
            "resource": "ec2",
            "title": "Enable EBS volume encryption",
            "action": "Plan encryption for attached EBS volumes using an approved encryption key.",
            "steps": [
                "Identify all attached EBS volumes and their data classification.",
                "Confirm the approved AWS KMS key and encryption requirements.",
                "Plan an encrypted-volume migration using snapshots where required.",
                "Validate the replacement volumes and application availability.",
            ],
            "risk_reduction": 25,
        },
        {
            "keys": ("ASM-EC2-003", "AWS_EC2_OPEN_SSH", "unrestricted_ssh", "ssh_from_anywhere"),
            "resource": "ec2",
            "title": "Restrict unrestricted SSH access",
            "action": "Replace unrestricted SSH ingress with approved administrative access.",
            "steps": [
                "Identify the security group allowing SSH from unrestricted sources.",
                "Confirm approved administrator IP ranges or access architecture.",
                "Plan to restrict SSH ingress to approved sources.",
                "Validate administrative access before retiring the old rule.",
            ],
            "risk_reduction": 35,
        },
        {
            "keys": ("ASM-S3-001", "AWS_S3_PUBLIC_ACCESS", "public_access", "public_bucket"),
            "resource": "s3",
            "title": "Restrict public S3 bucket access",
            "action": "Review bucket policies, access control lists and public-access settings.",
            "steps": [
                "Identify why the bucket is publicly accessible.",
                "Review bucket policies and access control lists.",
                "Plan to enable the appropriate S3 Block Public Access settings.",
                "Validate that approved applications and users retain required access.",
            ],
            "risk_reduction": 40,
        },
        {
            "keys": ("ASM-S3-002", "AWS_S3_ENCRYPTION_DISABLED", "encryption_enabled", "unencrypted_bucket"),
            "resource": "s3",
            "title": "Enable S3 default encryption",
            "action": "Configure an approved server-side encryption strategy for the bucket.",
            "steps": [
                "Review the bucket's data classification and encryption requirements.",
                "Select the approved S3-managed or KMS encryption option.",
                "Plan to enable default bucket encryption.",
                "Review existing objects separately because default encryption does not automatically re-encrypt them.",
                "Verify encryption settings and application access.",
            ],
            "risk_reduction": 25,
        },
        {
            "keys": ("ASM-S3-003", "AWS_S3_VERSIONING_DISABLED", "versioning_enabled", "versioning_disabled"),
            "resource": "s3",
            "title": "Enable S3 bucket versioning",
            "action": "Plan to enable versioning to improve recovery from accidental deletion or overwrite.",
            "steps": [
                "Review bucket retention and recovery requirements.",
                "Check storage costs and lifecycle-policy implications.",
                "Plan to enable bucket versioning.",
                "Verify that new object versions are being recorded.",
            ],
            "risk_reduction": 15,
        },
        {
            "keys": ("ASM-IAM-001", "AWS_IAM_MFA_DISABLED", "mfa_enabled", "mfa_disabled"),
            "resource": "iam",
            "title": "Enforce multi-factor authentication",
            "action": "Require MFA for the affected IAM identity.",
            "steps": [
                "Identify the affected IAM user or identity.",
                "Confirm an approved MFA method and enrollment procedure.",
                "Plan MFA enrollment and enforcement.",
                "Verify MFA-protected sign-in before closing the finding.",
            ],
            "risk_reduction": 30,
        },
        {
            "keys": ("ASM-IAM-002", "AWS_IAM_KEY_ROTATION_OVERDUE", "access_key_rotation", "rotation_overdue"),
            "resource": "iam",
            "title": "Rotate overdue IAM access keys",
            "action": "Plan a controlled access-key rotation with application validation.",
            "steps": [
                "Identify applications and services using the affected access key.",
                "Create a rotation and ownership plan.",
                "Plan replacement credentials and update dependent applications securely.",
                "Validate application functionality.",
                "Deactivate and retire the old key after successful validation.",
            ],
            "risk_reduction": 20,
        },
    ]

    @staticmethod
    def _value(obj: Any, key: str, default=None):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    @classmethod
    def _metadata(cls, asset: Any) -> dict:
        metadata = cls._value(asset, "metadata_json", None)

        if not isinstance(metadata, dict):
            metadata = cls._value(asset, "metadata", {})

        return metadata if isinstance(metadata, dict) else {}

    @classmethod
    def _resource_type(cls, asset: Any) -> str:
        return str(
            cls._value(asset, "resource_type", "")
        ).strip().lower()

    @classmethod
    def _match_rule(cls, finding: Any, asset: Any):
        finding_code = str(
            cls._value(finding, "finding_code", "")
        ).strip().lower()

        category = str(
            cls._value(finding, "category", "")
        ).strip().lower()

        title = str(
            cls._value(finding, "title", "")
        ).strip().lower()

        description = str(
            cls._value(finding, "description", "")
        ).strip().lower()

        resource_type = cls._resource_type(asset)
        searchable_text = " ".join(
            [finding_code, category, title, description]
        )

        for rule in cls.RULES:
            resource_matches = (
                not rule["resource"]
                or rule["resource"] in resource_type
            )

            keyword_matches = any(
                key.lower() in searchable_text
                for key in rule["keys"]
            )

            if resource_matches and keyword_matches:
                return rule

        return None

    @staticmethod
    def _estimated_reduction(severity: str, rule) -> int:
        if rule:
            return rule["risk_reduction"]

        estimates = {
            "CRITICAL": 25,
            "HIGH": 20,
            "MEDIUM": 12,
            "LOW": 5,
        }

        return estimates.get(severity.upper(), 5)

    @classmethod
    def generate_recommendation(
        cls,
        finding: Any,
        asset: Any,
        priority_info: dict | None = None,
    ) -> dict:
        finding_id = cls._value(finding, "id")
        asset_id = cls._value(finding, "asset_id")
        severity = str(
            cls._value(finding, "severity", "LOW")
        ).upper()

        rule = cls._match_rule(finding, asset)

        if rule:
            recommendation_title = rule["title"]
            recommended_action = rule["action"]
            steps = rule["steps"]
            recommendation_source = "MATCHED_REMEDIATION_RULE"
        else:
            recommendation_title = (
                f"Investigate: {cls._value(finding, 'title', 'Security finding')}"
            )

            recommended_action = str(
                cls._value(
                    finding,
                    "remediation",
                    "Review the finding and determine an appropriate corrective action.",
                )
            )

            steps = [
                "Review the finding description and affected cloud resource.",
                "Validate the issue against the current resource configuration.",
                "Review the existing remediation guidance.",
                "Prepare an approved corrective-action plan.",
                "Validate the resource after remediation.",
            ]

            recommendation_source = "FINDING_REMEDIATION_FALLBACK"

        reduction = cls._estimated_reduction(severity, rule)

        priority_info = priority_info or {}

        metadata = cls._metadata(asset)

        return {
            "finding_id": finding_id,
            "asset_id": asset_id,
            "finding_code": cls._value(finding, "finding_code"),
            "finding_title": cls._value(finding, "title"),
            "severity": severity,
            "status": cls._value(finding, "status"),
            "priority": priority_info.get("priority"),
            "priority_score": priority_info.get(
                "priority_score",
                priority_info.get("score"),
            ),
            "resource_type": cls._value(asset, "resource_type"),
            "resource_name": cls._value(asset, "resource_name"),
            "recommendation": {
                "title": recommendation_title,
                "action": recommended_action,
                "steps": steps,
                "source": recommendation_source,
            },
            "estimated_risk_reduction_percent": reduction,
            "risk_reduction_method": "RULE_BASED_ESTIMATE_NOT_GUARANTEED",
            "execution": {
                "mode": cls.EXECUTION_MODE,
                "action_allowed": False,
                "requires_approval": True,
                "real_cloud_changes": False,
                "dry_run_supported": True,
            },
            "context": {
                "cloud_provider": cls._value(asset, "cloud_provider"),
                "region": cls._value(asset, "region"),
                "metadata_available": bool(metadata),
            },
        }

    @classmethod
    def build_dry_run_plan(cls, recommendation: dict) -> dict:
        return {
            "module": cls.MODULE,
            "finding_id": recommendation.get("finding_id"),
            "asset_id": recommendation.get("asset_id"),
            "plan_status": "SIMULATED",
            "execution_mode": cls.EXECUTION_MODE,
            "proposed_action": recommendation["recommendation"]["action"],
            "planned_steps": recommendation["recommendation"]["steps"],
            "estimated_risk_reduction_percent": (
                recommendation["estimated_risk_reduction_percent"]
            ),
            "approval": {
                "required": True,
                "approved": False,
                "approval_status": "PENDING",
            },
            "safety": {
                "cloud_api_called": False,
                "resource_modified": False,
                "real_cloud_changes": False,
            },
        }
