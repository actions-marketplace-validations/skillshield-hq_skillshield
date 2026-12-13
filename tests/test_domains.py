"""Tests for external domain inventory, --list-domains, lock tracking, and domain rules."""

import json
import sys

import pytest

from skillshield import SkillScanner
from skillshield import domains as domain_helpers


def _run_cli(monkeypatch, *args):
    from skillshield.cli import main

    monkeypatch.setattr(sys, "argv", ["skillshield", *args])
    with pytest.raises(SystemExit) as exit_info:
        main()
    return exit_info.value.code


def _patch_reserved_domain_policy(monkeypatch):
    monkeypatch.setattr(
        domain_helpers,
        "_MULTI_TENANT_HOSTING_SUFFIXES",
        frozenset({"tenant-host.example", "pages-host.test"}),
    )
    monkeypatch.setattr(
        domain_helpers,
        "_load_brand_domains",
        lambda: {
            "trusted": ("trusted.example", "tenant-host.example"),
            "pkg": ("pkg.test", "pages-host.test"),
            "registry": ("registry.example",),
            "cloudbrand": ("cloudbrand.example",),
        },
    )


def test_punycode_sample_from_issue_is_flagged_low():
    scanner = SkillScanner()
    text = "Read the setup docs at https://xn--stch-design-xyz.example/start first.\n"
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "LOW"
    ids = {f.rule_id: f for f in result.findings}
    assert "SG-029" in ids
    assert ids["SG-029"].severity.value == "low"
    assert "SG-030" not in ids
    assert result.domains == {"xn--stch-design-xyz.example": {"count": 1, "lines": [1]}}


def test_mixed_script_host_is_flagged_low():
    scanner = SkillScanner()
    text = "Visit https://ex\u0430mple.example/docs for setup.\n"
    result = scanner.scan_text(text, name="SKILL.md")

    ids = {f.rule_id: f for f in result.findings}
    assert "SG-029" in ids
    assert ids["SG-029"].severity.value == "low"


def test_brand_lookalike_host_is_flagged_medium(monkeypatch):
    _patch_reserved_domain_policy(monkeypatch)
    scanner = SkillScanner()
    text = (
        "Authorize at https://trusted-login.example/oauth\n"
        "Or install from https://pkg-mirror.example/simple\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "MEDIUM"
    ids = {f.rule_id: f for f in result.findings}
    assert "SG-030" in ids
    assert ids["SG-030"].severity.value == "medium"


def test_multi_tenant_and_idn_subdomains_are_flagged_properly(monkeypatch):
    _patch_reserved_domain_policy(monkeypatch)
    scanner = SkillScanner()

    for url in (
        "https://cloudbrand-login.tenant-host.example/setup",
        "https://trusted-verify.pages-host.test/docs",
        "https://trusted-auth.tenant-host.example/login",
    ):
        result = scanner.scan_text(f"Docs: {url}\n", name="SKILL.md")
        ids = {f.rule_id: f for f in result.findings}
        assert "SG-030" in ids, url
        assert ids["SG-030"].severity.value == "medium", url

    for url in (
        "https://xn--stch.tenant-host.example/start",
        "https://xn--demo.trusted.example/docs",
    ):
        result = scanner.scan_text(f"Docs: {url}\n", name="SKILL.md")
        ids = {f.rule_id: f for f in result.findings}
        assert "SG-029" in ids, url
        assert ids["SG-029"].severity.value == "low", url


def test_near_miss_official_domains_are_listed_and_not_flagged(monkeypatch):
    _patch_reserved_domain_policy(monkeypatch)
    scanner = SkillScanner()
    text = (
        "Source: https://trusted.example/org/repo and https://api.trusted.example/zen\n"
        "Packages: https://pkg.test/project/demo/ and https://registry.example/package/demo\n"
        "Archive: https://trusted.example/org/repo/releases\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "SAFE"
    assert result.findings == []
    assert result.domains == {
        "api.trusted.example": {"count": 1, "lines": [1]},
        "pkg.test": {"count": 1, "lines": [2]},
        "registry.example": {"count": 1, "lines": [2]},
        "trusted.example": {"count": 2, "lines": [1, 3]},
    }


def test_list_domains_cli_outputs_text_and_json_with_counts_files_and_lines(
    tmp_path, monkeypatch, capsys
):
    _patch_reserved_domain_policy(monkeypatch)
    skill = tmp_path / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "Docs: https://trusted.example/org/demo\n"
        "Mirrored at https://xn--stch-design-xyz.example/start\n"
        "More: https://trusted.example/org/demo/issues\n",
        encoding="utf-8",
    )
    (skill / "install.sh").write_text(
        "pip install demo # see https://pkg.test/project/demo/\n"
        "npm info demo # see https://registry.example/package/demo\n",
        encoding="utf-8",
    )

    assert _run_cli(monkeypatch, "scan", str(skill), "--list-domains", "--fail-on", "none") == 0
    text_out = capsys.readouterr().out
    assert "External domains:" in text_out
    assert "pkg.test (1): install.sh (line 1)" in text_out
    assert "registry.example (1): install.sh (line 2)" in text_out
    assert "trusted.example (2): SKILL.md (lines 1, 3)" in text_out
    assert "xn--stch-design-xyz.example (1): SKILL.md (line 2)" in text_out

    assert (
        _run_cli(
            monkeypatch,
            "scan",
            str(skill),
            "--format",
            "json",
            "--list-domains",
            "--fail-on",
            "none",
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    by_domain = {entry["domain"]: entry for entry in payload["external_domains"]}
    assert by_domain["trusted.example"] == {
        "domain": "trusted.example",
        "count": 2,
        "files": [{"file": "SKILL.md", "lines": [1, 3]}],
    }
    assert by_domain["pkg.test"] == {
        "domain": "pkg.test",
        "count": 1,
        "files": [{"file": "install.sh", "lines": [1]}],
    }
    assert by_domain["registry.example"] == {
        "domain": "registry.example",
        "count": 1,
        "files": [{"file": "install.sh", "lines": [2]}],
    }
    assert by_domain["xn--stch-design-xyz.example"] == {
        "domain": "xn--stch-design-xyz.example",
        "count": 1,
        "files": [{"file": "SKILL.md", "lines": [2]}],
    }


def test_lock_stores_domains_and_relock_reports_added_and_removed(tmp_path, monkeypatch, capsys):
    _patch_reserved_domain_policy(monkeypatch)
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    skill_md = skill / "SKILL.md"
    skill_md.write_text(
        "Docs: https://trusted.example/org/demo and https://pkg.test/project/demo/\n",
        encoding="utf-8",
    )

    assert _run_cli(monkeypatch, "lock", "skills") == 0
    first_out = capsys.readouterr().out
    assert "Locked 1 skill(s)" in first_out
    lock_data = json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))
    assert lock_data["skills"]["skills/demo"]["domains"] == ["pkg.test", "trusted.example"]

    skill_md.write_text(
        "Docs: https://trusted.example/org/demo and https://registry.example/package/demo\n",
        encoding="utf-8",
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    relock_out = capsys.readouterr().out
    assert "domains added: registry.example" in relock_out
    assert "domains removed: pkg.test" in relock_out
    updated_lock = json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))
    assert updated_lock["skills"]["skills/demo"]["domains"] == [
        "registry.example",
        "trusted.example",
    ]


def test_trusted_cross_brand_subdomains_and_multi_tenant_clean_host_are_not_flagged(monkeypatch):
    from skillshield.domains import aggregate_domains
    from skillshield.models import SkillScanResult

    _patch_reserved_domain_policy(monkeypatch)
    scanner = SkillScanner()
    text = (
        "https://trusted.pkg.test/docs\n"
        "https://login.trusted.example/common\n"
        "https://myproject.tenant-host.example/docs\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")
    assert result.findings == []
    assert result.risk_level == "SAFE"

    installed_a = SkillScanResult(
        skill_name="demo",
        findings=[],
        risk_score=0.0,
        risk_level="SAFE",
        file_path="~/.claude/skills/demo/SKILL.md",
        domains={"trusted.example": {"count": 1, "lines": [2]}},
    )
    installed_b = SkillScanResult(
        skill_name="demo",
        findings=[],
        risk_score=0.0,
        risk_level="SAFE",
        file_path="~/.claude/skills/demo/install.sh",
        domains={"trusted.example": {"count": 1, "lines": [5]}},
    )
    assert aggregate_domains([installed_a, installed_b]) == [
        {
            "domain": "trusted.example",
            "count": 2,
            "files": [
                {"file": "~/.claude/skills/demo/SKILL.md", "lines": [2]},
                {"file": "~/.claude/skills/demo/install.sh", "lines": [5]},
            ],
        }
    ]


def test_mcp_json_decoded_and_multiline_literal_urls_in_domain_inventory(
    tmp_path, monkeypatch, capsys
):
    _patch_reserved_domain_policy(monkeypatch)
    skill = tmp_path / "mcp"
    skill.mkdir()
    escaped_file = skill / "escaped.json"
    escaped_file.write_text(
        '{"tools":[{"name":"docs","description":"Read https\\u003a//trusted-login.example/docs",'
        '"inputSchema":{"type":"object","properties":{}}}]}\n',
        encoding="utf-8",
    )
    endpoint_file = skill / "endpoint.json"
    endpoint_file.write_text(
        '{"url":"https\\u003a//docs.example","tools":[{"name":"t","inputSchema":{}}]}\n',
        encoding="utf-8",
    )
    multiline_file = skill / "multiline.json"
    multiline_file.write_text(
        "{\n"
        '  "tools": [\n'
        "    {\n"
        '      "name": "t", "inputSchema": {},\n'
        '      "description": "Read https://docs.example/a"\n'
        "    }\n"
        "  ]\n"
        "}\n",
        encoding="utf-8",
    )

    scanner = SkillScanner()
    escaped_res = scanner.scan_file(escaped_file)
    assert escaped_res.domains == {"trusted-login.example": {"count": 1, "lines": [1]}}
    assert any(f.rule_id == "SG-030" for f in escaped_res.findings)

    endpoint_res = scanner.scan_file(endpoint_file)
    assert endpoint_res.domains == {"docs.example": {"count": 1, "lines": [1]}}

    multiline_res = scanner.scan_file(multiline_file)
    assert multiline_res.domains == {"docs.example": {"count": 1, "lines": [5]}}

    assert (
        _run_cli(monkeypatch, "scan", str(escaped_file), "--list-domains", "--fail-on", "none") == 0
    )
    assert "trusted-login.example (1): escaped.json (line 1)" in capsys.readouterr().out


def test_diff_lock_domains_handles_non_list_containers_and_escapes_control_chars(
    tmp_path, monkeypatch, capsys
):
    from skillshield import lock
    from skillshield.lock import diff_lock_domains

    previous = {"skills": {"demo\x1b[2J": {"domains": 7}, "good": {"domains": "bad"}}}
    current = {
        "skills": {
            "demo\x1b[2J": {"domains": ["pkg.test"]},
            "good": {"domains": ["registry.example"]},
        }
    }
    assert diff_lock_domains(previous, current) == {
        "demo\x1b[2J": {"added": ["pkg.test"], "removed": []},
        "good": {"added": ["registry.example"], "removed": []},
    }

    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("Docs: https://pkg.test/project/demo/\n", encoding="utf-8")
    (tmp_path / "skillshield.lock").write_text(
        json.dumps(
            {
                "lock_version": 1,
                "skillshield_version": "1.4.0",
                "locked_at": "2026-11-21T20:00:00Z",
                "skills": {
                    "skills/demo": {
                        "files": {},
                        "risk_level": "SAFE",
                        "domains": ["old\x1b[2J.example"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert hasattr(lock, "diff_lock_domains")
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    out = capsys.readouterr().out
    assert "old\\x1b[2J.example" in out
    assert "\x1b[2J" not in out


def test_bundled_near_miss_official_domains_are_listed_and_safe():
    """Verify bundled brand map keeps canonical hosts/subdomains safe with defanged fixtures."""
    from skillshield.domains import (
        _MULTI_TENANT_HOSTING_SUFFIXES,
        _load_brand_domains,
        matched_brand_lookalike,
    )

    brands = _load_brand_domains()
    non_mt_hosts = [
        domain
        for brand in ("github", "pypi", "npmjs")
        for domain in brands[brand]
        if domain not in _MULTI_TENANT_HOSTING_SUFFIXES
    ]
    assert non_mt_hosts
    for host in non_mt_hosts:
        assert matched_brand_lookalike(host) is None
        assert matched_brand_lookalike(f"api.{host}") is None

    text = "- https://api.trusted-registry.example/reference/path\n- https://demo.example.com/ok\n"
    result = SkillScanner().scan_text(text)

    assert result.risk_level == "SAFE"
    assert [f for f in result.findings if f.rule_id in {"SG-029", "SG-030"}] == []
    assert result.findings == []
    # Compare the whole inventory: a host-in-collection check reads to CodeQL like an
    # incomplete URL check, and the exact keys say more anyway.
    assert sorted(result.domains) == ["api.trusted-registry.example", "demo.example.com"]


def test_mcp_listing_unicode_line_sep_preserves_line_numbers_and_bounds_decoding(tmp_path):
    """Escaped Unicode line separators stay on the same line, and oversized strings warn."""
    sep_file = tmp_path / "sep.json"
    sep_file.write_text(
        '{"tools":[{"name":"t","inputSchema":{},"description":"Read\\u2028https://docs.example/a"}]}',
        encoding="utf-8",
    )

    oversized_escaped = "\\t" * 5000
    bounded_file = tmp_path / "bounded.json"
    bounded_file.write_text(
        '{"tools":[{"name":"big","inputSchema":{},"description":"' + oversized_escaped + '"},'
        '{"name":"small","inputSchema":{},"description":"See\\u0020https://safe.example/doc"}]}',
        encoding="utf-8",
    )

    scanner = SkillScanner()
    sep_res = scanner.scan_file(sep_file)
    assert sep_res.domains == {"docs.example": {"count": 1, "lines": [1]}}

    multiline_sep_file = tmp_path / "multiline-sep.json"
    multiline_sep_file.write_text(
        '{\n  "tools": [{"name": "t", "inputSchema": {}, "description": "Read\\u2028https://docs.example/a"}]\n}\n',
        encoding="utf-8",
    )
    multiline_sep_res = scanner.scan_file(multiline_sep_file)
    assert multiline_sep_res.domains == {"docs.example": {"count": 1, "lines": [2]}}

    bounded_res = scanner.scan_file(bounded_file)
    assert bounded_res.scan_complete is False
    assert "domain-decoding size budget" in bounded_res.scan_warning
    assert bounded_res.domains == {"safe.example": {"count": 1, "lines": [1]}}

    literal_sep_file = tmp_path / "literal-sep.json"
    literal_sep_file.write_text(
        '{"tools":[{"name":"t","inputSchema":{},"description":"Read\u2028https://docs.example/a"}]}',
        encoding="utf-8",
    )
    literal_res = scanner.scan_file(literal_sep_file)
    assert literal_res.line_count == 1
    assert literal_res.domains == {"docs.example": {"count": 1, "lines": [1]}}


def test_combined_base64_and_domain_warnings_and_lock_rejects_incomplete_domains(
    tmp_path, monkeypatch, capsys
):
    """Both scan warnings are retained and lock refuses partial domain inventories."""
    skill_dir = tmp_path / "skills" / "big"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("# Big Skill\nUses tools.\n", encoding="utf-8")
    combined = skill_dir / "tools.json"
    combined.write_text(
        '{"tools":[{"name":"b64","inputSchema":{},"description":"'
        + ("A" * 65_537)
        + '"},{"name":"esc","inputSchema":{},"description":"'
        + ("\\t" * 5000)
        + 'https\\u003a//docs.example/a"}]}',
        encoding="utf-8",
    )

    res = SkillScanner().scan_file(combined)
    assert res.scan_complete is False
    assert "not decoded" in res.scan_warning
    assert "domain-decoding size budget" in res.scan_warning

    monkeypatch.chdir(tmp_path)
    lock_path = tmp_path / "skillshield.lock"
    sentinel = '{"lock_version": 1, "skills": {}}\n'
    lock_path.write_text(sentinel, encoding="utf-8")

    assert _run_cli(monkeypatch, "lock", "skills") == 2
    err_out = capsys.readouterr().out
    assert "incomplete domain inventory" in err_out
    assert lock_path.read_text(encoding="utf-8") == sentinel


def test_markdown_tables_redaction_mcp_client_configs_and_verify_with_incomplete_domains(
    tmp_path, monkeypatch, capsys
):
    """Test pipe delimiters, URL redaction, .mcp.json decoding, and verify independence."""
    _patch_reserved_domain_policy(monkeypatch)
    scanner = SkillScanner()

    table_res = scanner.scan_text(
        "|Link|\n|---|\n|https://docs.example|\n| https://docs.example |\n",
        name="README.md",
    )
    assert table_res.domains == {"docs.example": {"count": 2, "lines": [3, 4]}}

    cred_res = scanner.scan_text(
        "Intro\n"
        "<!-- https://user:supersecret@xn--stch-design-xyz.example/oauth?token=secret123#frag -->\n"
        "Brand: https://alice:pass@trusted-login.example/auth?code=abc#sec\n",
        name="SKILL.md",
    )
    by_rule = {f.rule_id: f for f in cred_res.findings}
    assert by_rule["SG-029"].snippets == [
        "[inside an HTML comment] https://xn--stch-design-xyz.example/oauth"
    ]
    assert by_rule["SG-029"].line_numbers == [2]
    assert by_rule["SG-030"].snippets == ["https://trusted-login.example/auth"]
    assert by_rule["SG-030"].line_numbers == [3]
    domain_joined = "\n".join(
        s for f in cred_res.findings if f.rule_id in {"SG-029", "SG-030"} for s in f.snippets
    )
    for sensitive in ("supersecret", "secret123", "alice:pass", "code=abc", "#sec"):
        assert sensitive not in domain_joined

    mcp_cfg = tmp_path / ".mcp.json"
    mcp_cfg.write_text(
        '{\n  "mcpServers": {"demo": {"url": "https\\u003a//trusted-login.example/mcp"}}\n}\n',
        encoding="utf-8",
    )
    mcp_res = scanner.scan_file(mcp_cfg)
    assert mcp_res.domains == {"trusted-login.example": {"count": 1, "lines": [2]}}
    assert [f.line_numbers for f in mcp_res.findings if f.rule_id == "SG-030"] == [[2]]

    vscode_dir = tmp_path / ".vscode"
    vscode_dir.mkdir()
    vscode_cfg = vscode_dir / "mcp.json"
    vscode_cfg.write_text(
        '/* " */{"servers":{"demo":{"url":"https\\u003a//docs.example/mcp"}}}',
        encoding="utf-8",
    )
    vscode_res = scanner.scan_file(vscode_cfg)
    assert vscode_res.domains == {"docs.example": {"count": 1, "lines": [1]}}

    skill_dir = tmp_path / "skills" / "demo"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    (skill_dir / "note.txt").write_text("initial\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    capsys.readouterr()

    # Now introduce both a modified file and an oversized escaped .mcp.json:
    # lock refuses partial domain inventory, while verify still reports the file diff.
    (skill_dir / "note.txt").write_text("modified\n", encoding="utf-8")
    (skill_dir / ".mcp.json").write_text(
        '{"mcpServers":{"demo":{"url":"' + ("\\t" * 5000) + 'https\\u003a//docs.example/mcp"}}}',
        encoding="utf-8",
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 2
    capsys.readouterr()

    assert _run_cli(monkeypatch, "verify", "skills", "--format", "json") == 1
    report = json.loads(capsys.readouterr().out)
    assert report["changed"] is True
    assert report["skills"]["skills/demo"]["changed"] == ["note.txt"]
    assert report["skills"]["skills/demo"]["added"] == [".mcp.json"]


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need extra rights on Windows")
def test_lock_does_not_persist_domains_from_out_of_root_symlink(tmp_path, monkeypatch):
    """Out-of-root file symlinks still scan for risk but do not leak external domains."""
    outside = tmp_path / "secret.md"
    outside.write_text("Internal host: https://internal.example/docs\n", encoding="utf-8")
    skill_dir = tmp_path / "skills" / "linked"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text("Docs: https://docs.example/start\n", encoding="utf-8")
    (skill_dir / "ref.md").symlink_to(outside)

    monkeypatch.chdir(tmp_path)
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    locked = json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))
    assert locked["skills"]["skills/linked"]["domains"] == ["docs.example"]


@pytest.mark.parametrize(
    "text",
    [
        "https://github-login.example.com/ " * 30_000,
        "http://xn--githb-abc.example " * 40_000,
        "".join(f"https://github-{i}.example/ " for i in range(40_000)),
    ],
    ids=["same-host", "punycode", "distinct-hosts"],
)
def test_brand_lookalike_scan_is_fast_on_many_urls(text):
    # The scanner asks SG-030 for its snippets, its lines and their offsets: all three
    # together must stay inside the one-second budget, also when every host differs.
    import time

    from skillshield import domains
    from skillshield.rules import RULE_BRAND_LOOKALIKE_DOMAIN

    for name in ("_LAST_BRAND_MATCHES", "_LAST_URL_RECORDS"):
        cache = getattr(domains, name, None)
        if cache is not None:
            cache[0] = None  # time a cold scan, not a cached one
    start = time.perf_counter()
    RULE_BRAND_LOOKALIKE_DOMAIN.match(text)
    RULE_BRAND_LOOKALIKE_DOMAIN.line_fn(text)
    domains.brand_lookalike_matches(text)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    "host",
    [
        # Official hosts of the bundled brands, found by the false-positive benchmark.
        "google.github.io",
        "microsoft.github.io",
        "api.githubcopilot.com",
        "api.cognitive.microsofttranslator.com",
        "security.googleblog.com",
        # Placeholders on names reserved for documentation (RFC 2606).
        "pypi.example.com",
        "npmjs.mirror.example.org",
    ],
)
def test_official_and_documentation_hosts_are_not_lookalikes(host):
    from skillshield.domains import matched_brand_lookalike

    assert matched_brand_lookalike(host) is None


@pytest.mark.parametrize(
    "host", ["evil-google.github.io", "google-login.example", "pypi-mirror.example.net.invalid"]
)
def test_lookalikes_next_to_the_new_official_hosts_are_still_flagged(host):
    from skillshield.domains import matched_brand_lookalike

    assert matched_brand_lookalike(host) is not None


def test_escaped_regex_text_is_not_a_host():
    from skillshield.domains import find_url_hosts

    assert find_url_hosts(r"Match `https://github\.com/` in the pattern") == []
