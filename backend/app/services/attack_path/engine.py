from collections import defaultdict


class AttackPathEngine:
    """
    Metadata-based cloud attack path analysis.
    Correlates asset exposures with active security findings.
    Does not perform real cloud scans or execute attacks.
    """

    SEVERITY_POINTS = {
        "CRITICAL": 40,
        "HIGH": 25,
        "MEDIUM": 10,
        "LOW": 3,
    }

    EXPOSURE_POINTS = {
        "PUBLIC_NETWORK_EXPOSURE": 25,
        "UNRESTRICTED_SSH": 40,
        "UNENCRYPTED_STORAGE": 25,
        "PUBLIC_BUCKET": 40,
        "UNENCRYPTED_BUCKET": 25,
        "MFA_DISABLED": 25,
        "OVERDUE_ACCESS_KEY_ROTATION": 10,
    }

    def _get(self, obj, key, default=None):
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    def _metadata(self, asset):
        metadata = (
            self._get(asset, "metadata_json")
            or self._get(asset, "metadata")
            or {}
        )
        return metadata if isinstance(metadata, dict) else {}

    def _security(self, asset):
        security = self._metadata(asset).get("security", {})
        return security if isinstance(security, dict) else {}

    def _is_active_asset(self, asset):
        return str(
            self._get(asset, "status", "")
        ).lower() == "active"

    def _is_active_finding(self, finding):
        status = str(
            self._get(finding, "status", "open")
        ).lower()
        return status not in {"resolved", "suppressed"}

    def _asset_exposures(self, asset):
        security = self._security(asset)
        resource_type = str(
            self._get(asset, "resource_type", "")
        ).lower()

        rules = {
            "ec2": [
                ("publicly_accessible", True, "PUBLIC_NETWORK_EXPOSURE"),
                (
                    "security_group_allows_ssh_from_anywhere",
                    True,
                    "UNRESTRICTED_SSH",
                ),
                ("encrypted_ebs", False, "UNENCRYPTED_STORAGE"),
            ],
            "s3": [
                ("public_access", True, "PUBLIC_BUCKET"),
                ("encryption_enabled", False, "UNENCRYPTED_BUCKET"),
            ],
            "iam": [
                ("mfa_enabled", False, "MFA_DISABLED"),
                (
                    "access_key_rotation_overdue",
                    True,
                    "OVERDUE_ACCESS_KEY_ROTATION",
                ),
            ],
        }

        category = next(
            (
                key for key in rules
                if key in resource_type
            ),
            None,
        )

        if category is None:
            return []

        return [
            code
            for field, expected, code in rules[category]
            if security.get(field) is expected
        ]

    def analyze(self, assets, findings):
        active_assets = [
            asset
            for asset in assets
            if self._is_active_asset(asset)
        ]

        assets_by_id = {
            self._get(asset, "id"): asset
            for asset in active_assets
        }

        findings_by_asset = defaultdict(list)

        for finding in findings:
            if not self._is_active_finding(finding):
                continue

            asset_id = self._get(finding, "asset_id")

            if asset_id in assets_by_id:
                findings_by_asset[asset_id].append(finding)

        paths = []

        for asset_id, asset in assets_by_id.items():
            exposures = self._asset_exposures(asset)
            asset_findings = findings_by_asset.get(asset_id, [])

            if not exposures and not asset_findings:
                continue

            exposure_score = sum(
                self.EXPOSURE_POINTS.get(code, 0)
                for code in exposures
            )

            finding_score = sum(
                self.SEVERITY_POINTS.get(
                    str(
                        self._get(finding, "severity", "")
                    ).upper(),
                    0,
                )
                for finding in asset_findings
            )

            # Avoid double-counting correlated exposure and findings.
            combined_score = min(
                max(exposure_score, finding_score),
                100,
            )

            if combined_score >= 70:
                risk_level = "CRITICAL"
            elif combined_score >= 40:
                risk_level = "HIGH"
            elif combined_score >= 20:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            stages = []

            if exposures:
                stages.append({
                    "stage": len(stages) + 1,
                    "name": "External Exposure",
                    "evidence": exposures,
                })

            if asset_findings:
                stages.append({
                    "stage": len(stages) + 1,
                    "name": "Security Weaknesses",
                    "evidence": [
                        {
                            "finding_id": self._get(finding, "id"),
                            "finding_code": self._get(
                                finding, "finding_code"
                            ),
                            "title": self._get(finding, "title"),
                            "severity": self._get(finding, "severity"),
                        }
                        for finding in asset_findings
                    ],
                })

            paths.append({
                "asset_id": asset_id,
                "resource_id": self._get(asset, "resource_id"),
                "resource_name": self._get(asset, "resource_name"),
                "resource_type": self._get(asset, "resource_type"),
                "region": self._get(asset, "region"),
                "attack_path_score": combined_score,
                "risk_level": risk_level,
                "exposure_score": exposure_score,
                "finding_score": finding_score,
                "scoring_method": "MAXIMUM_CORRELATED_RISK",
                "exposure_count": len(exposures),
                "finding_count": len(asset_findings),
                "stages": stages,
                "analysis_type": "SINGLE_ASSET_CORRELATION",
            })

        paths.sort(
            key=lambda item: item["attack_path_score"],
            reverse=True,
        )

        return {
            "module": "CLOUD_ATTACK_PATH_ANALYSIS",
            "analysis_mode": "METADATA_AND_FINDING_CORRELATION",
            "is_real_attack_observed": False,
            "summary": {
                "total_active_assets": len(active_assets),
                "identified_paths": len(paths),
                "critical_paths": sum(
                    path["risk_level"] == "CRITICAL"
                    for path in paths
                ),
                "high_paths": sum(
                    path["risk_level"] == "HIGH"
                    for path in paths
                ),
                "medium_paths": sum(
                    path["risk_level"] == "MEDIUM"
                    for path in paths
                ),
                "low_paths": sum(
                    path["risk_level"] == "LOW"
                    for path in paths
                ),
            },
            "attack_paths": paths,
        }
