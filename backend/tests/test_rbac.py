def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_viewer_can_read_but_cannot_perform_write_operations(
    client,
    role_tokens,
):
    headers = auth_headers(role_tokens["viewer"])

    # Viewer can read findings.
    response = client.get(
        "/api/v1/findings/",
        headers=headers,
    )
    assert response.status_code == 200

    # Viewer can read remediation recommendations.
    response = client.get(
        "/api/v1/remediation/overview",
        headers=headers,
    )
    assert response.status_code == 200

    # Viewer cannot create findings.
    response = client.post(
        "/api/v1/findings/",
        headers=headers,
        json={
            "asset_id": 1,
            "finding_code": "RBAC-VIEWER-001",
            "title": "Viewer Test Finding",
            "description": "Testing viewer write restrictions.",
            "category": "NETWORK_SECURITY",
            "severity": "HIGH",
            "remediation": "Restrict unauthorized network access.",
        },
    )
    assert response.status_code == 403

    # Viewer cannot change finding status.
    response = client.patch(
        "/api/v1/findings/1/status",
        headers=headers,
        json={
            "status": "investigating",
            "actor": "test-viewer",
        },
    )
    assert response.status_code == 403

    # Viewer cannot initiate remediation dry-runs.
    response = client.post(
        "/api/v1/remediation/findings/1/dry-run",
        headers=headers,
    )
    assert response.status_code == 403

    # Viewer cannot request remediation approval.
    response = client.post(
        "/api/v1/remediation/approvals/",
        headers=headers,
        json={
            "finding_id": 1,
            "requested_by": "test-viewer",
            "request_reason": "Viewer permission test.",
        },
    )
    assert response.status_code == 403


def test_analyst_can_perform_allowed_operations_but_cannot_decide_approval(
    client,
    role_tokens,
):
    headers = auth_headers(role_tokens["security_analyst"])

    # Analyst can create findings.
    response = client.post(
        "/api/v1/findings/",
        headers=headers,
        json={
            "asset_id": 1,
            "finding_code": "RBAC-ANALYST-001",
            "title": "Analyst Test Finding",
            "description": "Testing analyst finding creation.",
            "category": "NETWORK_SECURITY",
            "severity": "HIGH",
            "remediation": "Restrict unauthorized network access.",
        },
    )
    assert response.status_code == 201

    # Analyst can update finding lifecycle.
    response = client.patch(
        "/api/v1/findings/1/status",
        headers=headers,
        json={
            "status": "investigating",
            "actor": "test-analyst",
            "reason": "Starting investigation.",
        },
    )
    assert response.status_code == 200

    # Analyst can initiate remediation dry-runs.
    response = client.post(
        "/api/v1/remediation/findings/1/dry-run",
        headers=headers,
    )
    assert response.status_code == 200

    # Analyst can request approval.
    response = client.post(
        "/api/v1/remediation/approvals/",
        headers=headers,
        json={
            "finding_id": 1,
            "requested_by": "test-analyst",
            "request_reason": "Requesting controlled remediation.",
        },
    )
    assert response.status_code == 201

    approval_id = response.json()["approval"]["id"]

    # Analyst cannot approve or reject requests.
    response = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        headers=headers,
        json={
            "decision": "APPROVED",
            "decided_by": "test-analyst",
            "decision_reason": "Testing analyst restriction.",
        },
    )
    assert response.status_code == 403


def test_admin_can_decide_approval_requests(
    client,
    role_tokens,
):
    headers = auth_headers(role_tokens["admin"])

    created = client.post(
        "/api/v1/remediation/approvals/",
        headers=headers,
        json={
            "finding_id": 1,
            "requested_by": "test-admin",
            "request_reason": "Testing administrator permissions.",
        },
    )

    assert created.status_code == 201

    approval_id = created.json()["approval"]["id"]

    response = client.post(
        f"/api/v1/remediation/approvals/{approval_id}/decision",
        headers=headers,
        json={
            "decision": "APPROVED",
            "decided_by": "test-admin",
            "decision_reason": "Administrator approval test.",
        },
    )

    assert response.status_code == 200
    assert response.json()["approval"]["status"] == "APPROVED"
    assert response.json()["approval"]["decided_by"] == "test-admin@example.com"
