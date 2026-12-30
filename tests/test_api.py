from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from sentinel.api import create_app
from sentinel.approval import proposal_digest
from sentinel.contracts import ProposalDecision, ScanBundle
from sentinel.pipeline import SentinelPipeline
from sentinel.store import MemoryStore
from tests.test_module3 import _plan


def _headers(role: str = "Analyst") -> dict[str, str]:
    return {
        "X-Sentinel-Actor": str(uuid4()),
        "X-Sentinel-Role": role,
        "Idempotency-Key": str(uuid4()),
    }


def _client(pipeline=None, store=None, **options) -> TestClient:
    app = create_app(
        pipeline=pipeline or SentinelPipeline(), store=store or MemoryStore(), **options
    )
    return TestClient(app, base_url="http://localhost")


def test_scan_api_is_idempotent_and_exposes_module_one(sample_repo):
    store = MemoryStore()
    client = _client(SentinelPipeline(), store, local_root=sample_repo)
    headers = _headers()
    response = client.post(
        "/v1/repositories/scan",
        headers=headers,
        json={"repository_url": str(sample_repo), "requested_modules": ["phase0", "module1"]},
    )
    assert response.status_code == 202
    scan_id = response.json()["job_id"]
    replay = client.post(
        "/v1/repositories/scan",
        headers=headers,
        json={"repository_url": str(sample_repo), "requested_modules": ["phase0", "module1"]},
    )
    assert replay.json()["job_id"] == scan_id
    read_headers = {
        "X-Sentinel-Actor": headers["X-Sentinel-Actor"],
        "X-Sentinel-Role": "Viewer",
    }
    status = client.get(f"/v1/scans/{scan_id}", headers=read_headers)
    assert status.json()["state"] == "completed"
    candidates = client.get(f"/v1/scans/{scan_id}/potential-vulnerabilities", headers=read_headers)
    assert candidates.status_code == 200
    assert all(item["candidate_status"] == "potential" for item in candidates.json())


def test_api_enforces_roles(sample_repo):
    client = _client()
    response = client.post(
        "/v1/repositories/scan",
        headers=_headers(role="Viewer"),
        json={"repository_url": str(sample_repo)},
    )
    assert response.status_code == 403


def test_api_exposes_versioned_knowledge_graph():
    client = _client()
    headers = {
        "X-Sentinel-Actor": str(uuid4()),
        "X-Sentinel-Role": "Viewer",
    }
    summary = client.get("/v1/knowledge-graph", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["statistics"]["entities_total"] >= 4_800
    entity = client.get("/v1/knowledge-graph/entities/CWE-89", headers=headers)
    assert entity.status_code == 200
    assert entity.json()["entity"]["entity_id"] == "CWE-89"
    assert entity.json()["relations"]


@pytest.mark.parametrize(
    "source",
    [
        "/etc",
        "C:/Windows",
        "../outside",
        "https://evil.example/a/b",
        "file:///etc/passwd",
        ".",
        "a\0b",
        "https://github.com/../..",
    ],
)
def test_the_api_scans_only_github_addresses_unless_a_local_folder_is_allowed(source, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    for client in (_client(), _client(local_root=allowed)):
        answer = client.post(
            "/v1/repositories/scan", headers=_headers(), json={"repository_url": source}
        )
        assert answer.status_code == 422, source


@pytest.mark.parametrize("source", ["\\\\server\\share\\x", "//server/share/x", "/\\server/x"])
def test_a_network_folder_is_refused_without_looking_at_it(source, tmp_path, monkeypatch):
    client = _client(local_root=tmp_path)
    looked, original = [], Path.resolve

    def resolve(self, *args, **options):
        looked.append(str(self))
        return original(self, *args, **options)

    monkeypatch.setattr(Path, "resolve", resolve)
    answer = client.post(
        "/v1/repositories/scan", headers=_headers(), json={"repository_url": source}
    )
    assert answer.status_code == 422
    assert not [path for path in looked if "server" in path]


def test_a_request_for_another_host_name_is_refused():
    client = _client()
    assert client.get("/v1/knowledge-graph", headers={"Host": "evil.example"}).status_code == 400


def test_an_idempotency_key_belongs_to_one_caller_and_one_request(sample_repo):
    store = MemoryStore()
    client = _client(store=store, local_root=sample_repo)

    def start(headers, **changes):
        body = {"repository_url": str(sample_repo), "requested_modules": ["module1"], **changes}
        return client.post("/v1/repositories/scan", headers=headers, json=body)

    mine = _headers()
    first = start(mine).json()
    assert start(mine).json() == {**first, "idempotent_replay": True, "state": "completed"}
    assert start(mine, scan_profile="fast").status_code == 409
    other = {**_headers(), "Idempotency-Key": mine["Idempotency-Key"]}
    assert start(other).json()["job_id"] != first["job_id"], "another caller gets its own scan"
    assert start(_headers(), requested_modules=[]).status_code == 422
    start(_headers(), requested_modules=["phase0", "module3"])
    assert [record.requested_through for record in store.scans.values()][-1] == "module3"


def test_decisions_need_an_approver_and_the_exact_reviewed_proposal(sample_graph):
    finding, planning = _plan(sample_graph)
    store = MemoryStore()
    record, _ = store.create_scan(
        actor=uuid4(), key="k", request="{}", source="s", ref="HEAD", through="module3"
    )
    store.complete(
        record.scan_id,
        ScanBundle(graph=sample_graph, candidates=(), findings=(finding,), planning=planning),
    )
    client = _client(store=store)
    proposal = planning.remediations[0]
    scope = {
        "repository_id": "r",
        "base_commit_sha": sample_graph.snapshot.commit_sha,
        "paths": list(proposal.allowed_paths),
        "permitted_operations": ["patch_files"],
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    accept = {
        "proposal_version": proposal.version,
        "proposal_sha256": proposal_digest(proposal),
        "decision": ProposalDecision.ACCEPT.value,
        "scope": scope,
    }
    url = f"/v1/scans/{record.scan_id}/proposals/{proposal.proposal_id}/decisions"

    def decide(role="Approver", **changes):
        return client.post(url, headers=_headers(role), json={**accept, **changes}).status_code

    assert decide("Analyst") == 403
    assert decide(proposal_version=proposal.version + 1) == 409
    assert decide(proposal_sha256="0" * 64) == 403
    assert decide(scope={**scope, "paths": ["other.py"]}) == 403
    assert decide(scope=None) == 403
    assert store.approvals == []
    assert decide() == 200
    assert decide(decision=ProposalDecision.REJECT.value, scope=None) == 200
    audit = client.get("/v1/audit-events", headers=_headers("Auditor")).json()
    assert [event["decision"] for event in audit] == [
        ProposalDecision.ACCEPT.value,
        ProposalDecision.REJECT.value,
    ]
    assert client.get("/v1/audit-events", headers=_headers("Viewer")).status_code == 403
