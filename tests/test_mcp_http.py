"""Remote MCP: bearer auth, tool annotations, project isolation over HTTP."""

from __future__ import annotations

from typing import Any

import anyio
import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.mcp_server import asgi_app, build_server, require_http_token
from portable_context.mcp_tools import list_projects, search_context

mcp = pytest.importorskip("mcp")
starlette = pytest.importorskip("starlette")

from starlette.testclient import TestClient  # noqa: E402

TOKEN = "test-pctx-token-not-a-secret"


def _client(root, *, token: str = TOKEN) -> TestClient:
    app = asgi_app(root, token=token, json_response=True)
    return TestClient(app)


def _auth(token: str = TOKEN) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _rpc(client: TestClient, method: str, params: dict[str, Any] | None = None, *, id: int = 1) -> Any:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": id, "method": method}
    if params is not None:
        payload["params"] = params
    response = client.post("/mcp", json=payload, headers=_auth())
    assert response.status_code == 200, response.text
    body = response.json()
    if "error" in body:
        return body
    return body.get("result", body)


def _session(client: TestClient) -> None:
    init = _rpc(
        client,
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pctx-tests", "version": "0"},
        },
    )
    assert init.get("protocolVersion") or init.get("serverInfo") or init
    client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=_auth(),
    )


def test_http_refuses_when_token_unset(monkeypatch: pytest.MonkeyPatch, jordan) -> None:
    monkeypatch.delenv("PCTX_MCP_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="PCTX_MCP_TOKEN"):
        require_http_token()
    result = CliRunner().invoke(main, ["mcp", "--http", "--path", str(jordan)])
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "PCTX_MCP_TOKEN" in combined


def test_http_auth_refusal(jordan) -> None:
    with _client(jordan) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["ok"] is True
        healthz = client.get("/healthz")
        assert healthz.status_code == 401

        missing = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        assert missing.status_code == 401

        wrong = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers=_auth("wrong-token"),
        )
        assert wrong.status_code == 401


def test_tool_annotations() -> None:
    # Instance path is unused for registration; tools are closed over at call time.
    from pathlib import Path

    server = build_server(Path("."))
    tools = anyio.run(server.list_tools)
    by_name = {t.name: t for t in tools}
    for name in (
        "get_core",
        "list_projects",
        "get_project_context",
        "search_context",
        "read_note",
    ):
        anns = by_name[name].annotations
        assert anns is not None
        assert anns.readOnlyHint is True
    write = by_name["propose_update"].annotations
    assert write is not None
    assert write.readOnlyHint is False
    assert write.destructiveHint is False


def test_project_isolation_over_http(jordan) -> None:
    cfg = jordan / "context.yaml"
    text = cfg.read_text(encoding="utf-8")
    if "deny_projects: []" in text:
        cfg.write_text(text.replace("deny_projects: []", "deny_projects: [hidden-x]"), encoding="utf-8")
    hidden = jordan / "projects" / "hidden-x"
    hidden.mkdir(parents=True, exist_ok=True)
    (hidden / "context.md").write_text(
        "---\ntype: project\nid: project.hidden-x\ntitle: Hidden\n"
        "permalink: project-hidden-x\nstatus: active\nprivacy: public_ok\n"
        "---\n\nHiddenXMarker must not appear.\n",
        encoding="utf-8",
    )

    assert all(row["slug"] != "hidden-x" for row in list_projects(jordan))
    assert search_context(jordan, "warehouse freshness") == []

    with _client(jordan) as client:
        _session(client)
        listed = _rpc(client, "tools/call", {"name": "list_projects", "arguments": {}}, id=2)
        blob = str(listed)
        assert "hidden-x" not in blob
        assert "atlas" in blob.lower() or "Atlas" in blob

        core_only = _rpc(
            client,
            "tools/call",
            {"name": "search_context", "arguments": {"query": "warehouse freshness"}},
            id=3,
        )
        assert "warehouse" not in str(core_only).lower() or (
            isinstance(core_only, dict)
            and not (core_only.get("content") or core_only.get("structuredContent"))
        )

        atlas = _rpc(
            client,
            "tools/call",
            {
                "name": "search_context",
                "arguments": {"query": "warehouse freshness", "project": "atlas"},
            },
            id=4,
        )
        assert "warehouse" in str(atlas).lower() or "atlas" in str(atlas).lower()

        denied = _rpc(
            client,
            "tools/call",
            {"name": "get_project_context", "arguments": {"project": "hidden-x"}},
            id=5,
        )
        err = str(denied).lower()
        assert "denied" in err or "error" in err or "isError" in str(denied)


def test_http_refuses_instance_only_by_default(jordan) -> None:
    from tests.test_project_bundles import _write_project

    import yaml

    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["attach"] = ["private-lab"]
    man.write_text(yaml.safe_dump(data), encoding="utf-8")

    with _client(jordan) as client:
        _session(client)
        refused = _rpc(
            client,
            "tools/call",
            {"name": "get_project_context", "arguments": {"project": "private-lab"}},
            id=6,
        )
        blob = str(refused).lower()
        assert "instance_only" in blob or "error" in blob or "isError" in str(refused)
        atlas = _rpc(
            client,
            "tools/call",
            {"name": "get_project_context", "arguments": {"project": "atlas"}},
            id=7,
        )
        assert "PrivateLabMarker" not in str(atlas)
