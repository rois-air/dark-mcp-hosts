"""The multi-registry survey arm: air/tools/registry_scrape.py's JSONL."""
import json

from darkhosts.stages import s1_seed


def _write(tmp_path, rows):
    path = tmp_path / "mcp_hosts.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return str(path)


def test_same_host_in_two_registries_is_one_target_with_both_sources(tmp_path):
    seed = _write(tmp_path, [
        {"hostname": "mcp.asana.com", "url": "https://mcp.asana.com/sse",
         "source": "awesome", "server_name": "Asana"},
        {"hostname": "mcp.asana.com", "url": "https://mcp.asana.com/mcp",
         "source": "official", "server_name": "Asana"},
    ])
    records = s1_seed.run(output_path=str(tmp_path / "01_seed.json"),
                          registry_scrape_path=seed)

    assert len(records) == 1
    rec = records[0]
    assert rec["target_id"] == "mcp.asana.com:443"
    assert {s["source"] for s in rec["sources"]} == {"registry:awesome", "registry:official"}
    assert sorted(rec["paths"]) == ["/mcp", "/sse"]


def test_skips_ip_literals_templated_urls_and_blank_lines(tmp_path):
    path = tmp_path / "mcp_hosts.jsonl"
    path.write_text("\n".join([
        json.dumps({"hostname": "1.2.3.4", "url": "https://1.2.3.4/mcp",
                    "source": "mcpso", "server_name": "ip"}),
        json.dumps({"hostname": "tpl.example.com", "url": "https://{tenant}.example.com/mcp",
                    "source": "glama", "server_name": "templated"}),
        # the survey carries angle-bracket placeholders HTML-escaped
        json.dumps({"hostname": "&lt;device&gt;.&lt;tailnet&gt;.ts.net",
                    "url": "https://&lt;device&gt;.&lt;tailnet&gt;.ts.net/mcp",
                    "source": "glama", "server_name": "placeholder"}),
        "",
        json.dumps({"hostname": "mcp.canva.com", "url": "https://mcp.canva.com/mcp",
                    "source": "docker", "server_name": "Canva"}),
    ]) + "\n")

    records = s1_seed.run(output_path=str(tmp_path / "01_seed.json"),
                          registry_scrape_path=str(path))

    assert [r["target_id"] for r in records] == ["mcp.canva.com:443"]


def test_non_default_port_and_paas_suffix_survive(tmp_path):
    seed = _write(tmp_path, [
        {"hostname": "foo.fly.dev", "url": "http://foo.fly.dev:8080/mcp",
         "source": "pulsemcp", "server_name": "Foo"},
    ])
    records = s1_seed.run(output_path=str(tmp_path / "01_seed.json"),
                          registry_scrape_path=seed)

    assert records[0]["target_id"] == "foo.fly.dev:8080"
    assert records[0]["meta"]["paas_suffix"] == "fly.dev"
