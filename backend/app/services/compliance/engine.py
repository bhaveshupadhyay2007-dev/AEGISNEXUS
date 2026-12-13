class CloudComplianceEngine:
    """
    Metadata-based cloud compliance assessment.

    This engine evaluates selected AWS security controls.
    It does not claim complete CIS benchmark certification.
    """

    CONTROLS = [
        {
            "control_id": "CIS-AWS-IAM-001",
            "title": "IAM user MFA enabled",
            "category": "IDENTITY_AND_ACCESS",
            "resource_types": ["IAM"],
            "metadata_key": "mfa_enabled",
            "expected_value": True,
            "severity": "HIGH",
            "description": "IAM users should have multi-factor authentication enabled.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-IAM-002",
            "title": "Access key rotation",
            "category": "IDENTITY_AND_ACCESS",
            "resource_types": ["IAM"],
            "metadata_key": "access_key_rotation_overdue",
            "expected_value": False,
            "severity": "MEDIUM",
            "description": "IAM access keys should be rotated regularly.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-S3-001",
            "title": "S3 bucket public access",
            "category": "DATA_PROTECTION",
            "resource_types": ["S3"],
            "metadata_key": "public_access",
            "expected_value": False,
            "severity": "CRITICAL",
            "description": "S3 buckets should not allow public access.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-S3-002",
            "title": "S3 bucket encryption",
            "category": "DATA_PROTECTION",
            "resource_types": ["S3"],
            "metadata_key": "encryption_enabled",
            "expected_value": True,
            "severity": "HIGH",
            "description": "S3 bucket encryption should be enabled.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-S3-003",
            "title": "S3 bucket versioning",
            "category": "DATA_PROTECTION",
            "resource_types": ["S3"],
            "metadata_key": "versioning_enabled",
            "expected_value": True,
            "severity": "MEDIUM",
            "description": "S3 bucket versioning should be enabled.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-EC2-001",
            "title": "EC2 public exposure",
            "category": "NETWORK_SECURITY",
            "resource_types": ["EC2"],
            "metadata_key": "publicly_accessible",
            "expected_value": False,
            "severity": "HIGH",
            "description": "EC2 resources should not have unintended public exposure.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-EC2-002",
            "title": "Unrestricted SSH access",
            "category": "NETWORK_SECURITY",
            "resource_types": ["EC2"],
            "metadata_key": "security_group_allows_ssh_from_anywhere",
            "expected_value": False,
            "severity": "CRITICAL",
            "description": "SSH access should not be allowed from unrestricted sources.",
            "framework": "CIS AWS Foundations Benchmark",
        },
        {
            "control_id": "CIS-AWS-EC2-003",
            "title": "EBS volume encryption",
            "category": "DATA_PROTECTION",
            "resource_types": ["EC2"],
            "metadata_key": "encrypted_ebs",
            "expected_value": True,
            "severity": "HIGH",
            "description": "EBS volumes should use encryption.",
            "framework": "CIS AWS Foundations Benchmark",
        },
    ]

    def _get_value(self, obj, key, default=None):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    def _get_metadata(self, asset):
        metadata = self._get_value(asset, "metadata_json")

        if metadata is None:
            metadata = self._get_value(asset, "metadata", {})

        return metadata if isinstance(metadata, dict) else {}

    def _get_resource_family(self, resource_type):
        value = str(resource_type or "").upper()

        if "EC2" in value:
            return "EC2"
        if "S3" in value:
            return "S3"
        if "IAM" in value:
            return "IAM"

        return None

    def _get_asset_id(self, asset):
        return self._get_value(asset, "id")

    def _get_asset_status(self, asset):
        return str(self._get_value(asset, "status", "")).lower()

    def _evaluate_control(self, asset, control):
        metadata = self._get_metadata(asset)
        security = metadata.get("security", {})

        if not isinstance(security, dict):
            security = {}

        key = control["metadata_key"]

        if key not in security:
            return {
                "status": "NOT_ASSESSED",
                "observed_value": None,
                "evidence": "Required security metadata is unavailable.",
            }

        observed = security[key]

        if not isinstance(observed, bool):
            return {
                "status": "NOT_ASSESSED",
                "observed_value": observed,
                "evidence": "Security metadata value is not a valid boolean.",
            }

        passed = observed is control["expected_value"]

        return {
            "status": "PASS" if passed else "FAIL",
            "observed_value": observed,
            "evidence": (
                f"Observed {key}={observed}; "
                f"expected {control['expected_value']}."
            ),
        }

    def analyze(self, assets, findings=None):
        findings = findings or []

        active_assets = [
            asset for asset in assets
            if self._get_asset_status(asset) == "active"
        ]

        results = []
        category_summary = {}

        for asset in active_assets:
            asset_id = self._get_asset_id(asset)
            resource_type = self._get_value(asset, "resource_type")
            family = self._get_resource_family(resource_type)

            if family is None:
                continue

            asset_findings = [
                finding for finding in findings
                if self._get_value(finding, "asset_id") == asset_id
                and str(self._get_value(finding, "status", "open")).lower()
                not in {"resolved", "suppressed"}
            ]

            for control in self.CONTROLS:
                if family not in control["resource_types"]:
                    continue

                evaluation = self._evaluate_control(asset, control)

                result = {
                    "asset_id": asset_id,
                    "resource_id": self._get_value(asset, "resource_id"),
                    "resource_name": self._get_value(asset, "resource_name"),
                    "resource_type": resource_type,
                    "control_id": control["control_id"],
                    "framework": control["framework"],
                    "title": control["title"],
                    "category": control["category"],
                    "severity": control["severity"],
                    "description": control["description"],
                    "status": evaluation["status"],
                    "observed_value": evaluation["observed_value"],
                    "evidence": evaluation["evidence"],
                    "related_active_findings": len(asset_findings),
                }

                results.append(result)

                category = control["category"]
                category_summary.setdefault(
                    category,
                    {"pass": 0, "fail": 0, "not_assessed": 0},
                )

                category_summary[category][
                    evaluation["status"].lower()
                ] += 1

        passed = sum(1 for item in results if item["status"] == "PASS")
        failed = sum(1 for item in results if item["status"] == "FAIL")
        not_assessed = sum(
            1 for item in results
            if item["status"] == "NOT_ASSESSED"
        )

        assessed = passed + failed

        compliance_score = (
            round((passed / assessed) * 100, 2)
            if assessed else 0.0
        )

        return {
            "module": "CLOUD_COMPLIANCE_AND_GOVERNANCE",
            "framework": "CIS AWS Foundations Benchmark",
            "assessment_scope": "SELECTED_METADATA_BASED_CONTROLS",
            "is_certified": False,
            "is_real_cloud_assessment": False,
            "summary": {
                "active_assets_assessed": len(active_assets),
                "total_controls": len(results),
                "passed_controls": passed,
                "failed_controls": failed,
                "not_assessed_controls": not_assessed,
                "assessed_controls": assessed,
                "compliance_score": compliance_score,
            },
            "categories": category_summary,
            "controls": results,
            "data_source": "ASSET_METADATA_AND_POSTGRESQL_FINDINGS",
        }
