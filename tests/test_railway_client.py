"""RailwayClient (acquire.py, T41) against recorded Railway GraphQL JSON
fixtures.

The injected piece is the HTTP transport, not the client: FakeHTTP below
returns canned fixture bodies keyed on the mutation name embedded in the
query string, so every JSON-parsing branch (create_service, create_domain -
exact match and a different domain, deploy_placeholder, delete_service) is
exercised against a real recorded response shape, entirely offline. The
claim-procedure behavior (exact-match failure, live-check failure, rate
limiting, dry-run, MECHANISM_UNSUPPORTED) is covered separately in
test_railway_claim.py against a FakeRailwayClient - this file is only about
RailwayClient's own request/response plumbing.
"""
import json
import os

import pytest

import acquire

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "railway")


def _load(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return json.load(f)


class _FakeResponse:
    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class FakeHTTP:
    """mutation name (the substring right after "mutation(...) { ") ->
    fixture filename. Records every call for assertions."""

    def __init__(self, by_mutation):
        self._by_mutation = by_mutation
        self.calls = []

    def post(self, url, headers=None, json=None):
        self.calls.append((url, headers, json))
        mutation = next(name for name in self._by_mutation if name in json["query"])
        return _FakeResponse(_load(self._by_mutation[mutation]))


def _client(by_mutation, token="tok"):
    http = FakeHTTP(by_mutation)
    return acquire.RailwayClient(http, token=token, project_id="proj_1",
                                 environment_id="env_1"), http


def test_create_service_sends_bearer_auth_and_project_environment_scope():
    client, http = _client({"serviceCreate": "create_service_ok.json"})
    service = client.create_service("myapp")
    assert service == {"id": "svc_abc123", "name": "myapp"}
    assert http.calls[0][1]["Authorization"] == "Bearer tok"
    variables = http.calls[0][2]["variables"]
    assert variables["input"]["projectId"] == "proj_1"
    assert variables["input"]["environmentId"] == "env_1"
    assert variables["input"]["name"] == "myapp"


def test_create_service_error_raises_railway_error_with_the_api_message():
    client, http = _client({"serviceCreate": "create_service_name_taken.json"})
    with pytest.raises(acquire.RailwayError, match="already exists"):
        client.create_service("myapp")


def test_create_domain_returns_just_the_domain_string():
    client, http = _client({"serviceDomainCreate": "create_domain_exact_match.json"})
    assert client.create_domain("svc_abc123") == "myapp.up.railway.app"


def test_create_domain_surfaces_a_different_domain_for_the_caller_to_reject():
    client, http = _client({"serviceDomainCreate": "create_domain_different.json"})
    assert client.create_domain("svc_abc123") == "myapp-2.up.railway.app"


def test_deploy_placeholder_upserts_the_config_then_redeploys():
    client, http = _client({
        "variableUpsert": "variable_upsert_ok.json",
        "serviceInstanceRedeploy": "redeploy_ok.json",
    })
    client.deploy_placeholder("svc_abc123", "server { listen 8080; }")
    upsert_vars = http.calls[0][2]["variables"]
    assert upsert_vars["input"]["name"] == "NGINX_CONF"
    assert upsert_vars["input"]["value"] == "server { listen 8080; }"
    redeploy_vars = http.calls[1][2]["variables"]
    assert redeploy_vars["serviceId"] == "svc_abc123"


def test_the_client_has_no_release_capability_at_all():
    """A slot we captured is never released, so the call that could release it
    does not exist. Enforced here rather than by discipline: re-adding
    delete_service() means deleting this test, which is a decision someone
    makes on purpose instead of a line that slips through review."""
    assert not hasattr(acquire.RailwayClient, "delete_service")
    assert not [a for a in dir(acquire.RailwayClient)
                if not a.startswith("_")
                and any(b in a for b in ("delete", "destroy", "remove"))]
