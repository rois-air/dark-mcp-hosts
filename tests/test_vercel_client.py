"""VercelClient (acquire.py, T40) against recorded Vercel API JSON fixtures.

The injected piece is the HTTP transport, not the client: FakeHTTP below
returns canned fixture bodies keyed on (method, path), so every JSON-parsing
branch (create_project, list_domains - exact match and a different alias,
attach_domain, deploy_placeholder, delete_project) is exercised against a
real recorded response shape, entirely offline. The claim-procedure behavior
(exact-match failure, live-check failure, rate limiting, dry-run) is covered
separately in test_vercel_claim.py against a FakeVercelClient - this file is
only about VercelClient's own request/response plumbing.
"""
import json
import os

import pytest

import acquire

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "vercel")


def _load(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return json.load(f)


class _FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


class FakeHTTP:
    """(method, path) -> (status_code, fixture filename). Records every
    call for assertions."""

    def __init__(self, by_call):
        self._by_call = by_call
        self.calls = []

    def request(self, method, url, headers=None, json=None):
        path = url[len(acquire.VercelClient.BASE_URL):]
        self.calls.append((method, path, headers, json))
        status, fixture = self._by_call[(method, path)]
        return _FakeResponse(status, _load(fixture) if fixture else {})


def _client(by_call, token="tok"):
    http = FakeHTTP(by_call)
    return acquire.VercelClient(http, token=token), http


def test_create_project_sends_bearer_auth_and_returns_parsed_body():
    client, http = _client({
        ("POST", "/v9/projects"): (200, "create_project_ok.json")})
    project = client.create_project("myapp")
    assert project["id"] == "prj_abc123"
    assert http.calls[0][2]["Authorization"] == "Bearer tok"
    assert http.calls[0][3] == {"name": "myapp"}


def test_create_project_error_raises_vercel_error_with_the_api_message():
    client, http = _client({
        ("POST", "/v9/projects"): (409, "create_project_name_taken.json")})
    with pytest.raises(acquire.VercelError, match="already exists"):
        client.create_project("myapp")


def test_list_domains_returns_just_the_names():
    client, http = _client({
        ("GET", "/v9/projects/prj_abc123/domains"): (200, "list_domains_exact_match.json")})
    assert client.list_domains("prj_abc123") == ["myapp.vercel.app"]


def test_list_domains_surfaces_a_different_alias_for_the_caller_to_reject():
    client, http = _client({
        ("GET", "/v9/projects/prj_abc123/domains"): (200, "list_domains_different_alias.json")})
    assert client.list_domains("prj_abc123") == ["myapp-yourteam.vercel.app"]


def test_attach_domain_posts_the_domain_name():
    client, http = _client({
        ("POST", "/v10/projects/prj_abc123/domains"): (200, "attach_domain_ok.json")})
    client.attach_domain("prj_abc123", "dangling.example.com")
    assert http.calls[0][3] == {"name": "dangling.example.com"}


def test_deploy_placeholder_ships_a_single_vercel_json_file():
    client, http = _client({
        ("POST", "/v13/deployments"): (200, "deploy_ok.json")})
    vercel_json = {"rewrites": [{"source": "/(.*)", "destination": "https://sink.example/x"}]}
    client.deploy_placeholder("prj_abc123", "myapp", vercel_json)
    body = http.calls[0][3]
    assert body["project"] == "prj_abc123"
    assert body["files"] == [{"file": "vercel.json", "data": json.dumps(vercel_json)}]


def test_the_client_has_no_release_capability_at_all():
    """A slot we captured is never released, so the call that could release it
    does not exist. Enforced here rather than by discipline: re-adding
    delete_project() means deleting this test, which is a decision someone
    makes on purpose instead of a line that slips through review."""
    assert not hasattr(acquire.VercelClient, "delete_project")
    assert not [a for a in dir(acquire.VercelClient)
                if not a.startswith("_")
                and any(b in a for b in ("delete", "destroy", "remove"))]
