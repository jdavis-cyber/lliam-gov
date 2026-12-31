"""KGS-1141 — strict approves only what went through the AI management system.

No model provider, local model runtime or MCP server has been approved for
strict yet, so the shipped lists are empty, and empty means nothing is allowed.
"""

from __future__ import annotations

import importlib
import shutil
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

# What the change process has approved for strict. Add a name here only in the
# pull request that adds an approved entry to a list.
APPROVED_PROVIDERS: set[str] = set()
APPROVED_MCP_SERVERS: set[str] = set()


def _load(rel: str):
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


def test_shipped_lists_hold_only_approved_names():
    assert {p["id"] for p in _load("policy/provider-allowlist.yaml")["providers"]} == APPROVED_PROVIDERS
    assert {s["name"] for s in _load("policy/mcp-allowlist.yaml")["approved_servers"]} == APPROVED_MCP_SERVERS


def test_no_strict_setting_names_an_unapproved_provider():
    security = _load("cli-config.gov.yaml")["security"]
    assert set(security["allowed_providers"]) == APPROVED_PROVIDERS
    assert set(security["local_provider_preference"]) <= APPROVED_PROVIDERS
    assert {a["provider"] for a in security["accounts"]} <= APPROVED_PROVIDERS
    enforcement = _load("policy/provider-allowlist.yaml")["enforcement"]
    assert set(enforcement["high_sensitivity"]["preference"]) <= APPROVED_PROVIDERS
    assert {p["fail_closed_to"] for p in enforcement["paths"].values() if "fail_closed_to" in p} <= APPROVED_PROVIDERS
    assert {m["provider"] for m in _load("policy/governed/model-cards.yaml")["models"]} <= APPROVED_PROVIDERS
    manifest_models = _load("model_manifest.yaml")["models"] or {}
    assert {str(m).partition("/")[0] for m in manifest_models.values()} <= APPROVED_PROVIDERS


@pytest.fixture
def strict_with_shipped_lists(tmp_path, monkeypatch):
    from lliam_cli import config as cfg_mod
    from lliam_cli import provider_allowlist as pa
    from tools import mcp_allowlist as ma

    config = {"model": {}, "security": {
        "posture": "strict", "provider_allowlist_enforce": True, "mcp_allowlist_enforce": True,
    }}
    for key in ("provider", "mcp"):
        shipped = tmp_path / f"{key}-allowlist.yaml"
        shutil.copy(ROOT / f"policy/{key}-allowlist.yaml", shipped)
        config["security"][f"{key}_allowlist_path"] = str(shipped)
    monkeypatch.setattr(cfg_mod, "load_config", lambda *a, **k: config)
    pa.reset_provider_allowlist_cache()
    ma.reset_mcp_allowlist_cache()
    yield config
    pa.reset_provider_allowlist_cache()
    ma.reset_mcp_allowlist_cache()


@pytest.mark.parametrize("provider,url", [
    ("lmstudio", "http://127.0.0.1:1234/v1"),
    ("ollama", "http://127.0.0.1:11434/v1"),
    ("vllm", "http://localhost:8000/v1"),
    ("bedrock", "https://bedrock-runtime.us-gov-west-1.amazonaws.com"),
    ("openai", "https://api.openai.com/v1"),
])
@pytest.mark.parametrize("path", ["primary", "fallback", "moa", "auxiliary", "delegation"])
def test_strict_refuses_every_provider(strict_with_shipped_lists, provider, url, path):
    from lliam_cli import provider_allowlist as pa

    decision = pa.validate_provider(provider, url, path=path, cui=True)
    assert decision.disposition == "deny"
    assert f"provider '{provider}' not on the approved allowlist" in decision.reason


def test_strict_refuses_every_mcp_server(strict_with_shipped_lists):
    from tools import mcp_allowlist as ma

    decision = ma.check_mcp_server("gov-filesystem", {
        "command": "uvx", "args": ["mcp-server-filesystem", "--root", "/srv/cui/workspace", "--read-only"],
        "tools": {"include": ["read_file"]}})
    assert decision.allowed is False
    assert "'gov-filesystem' not in the approved MCP allowlist" in decision.reason


@pytest.mark.parametrize("model", [{}, {"provider": "lmstudio", "base_url": "http://127.0.0.1:1234/v1"}])
def test_strict_does_not_start_without_an_approved_provider(strict_with_shipped_lists, model):
    from lliam_cli import security_audit_startup as sas

    strict_with_shipped_lists["model"] = model
    with pytest.raises(sas.ProviderAllowlistError, match="no model provider is approved for the strict profile"):
        sas.enforce_provider_allowlist_at_startup(config=strict_with_shipped_lists, force=True)


def test_the_standard_profile_ignores_the_empty_lists(strict_with_shipped_lists):
    from lliam_cli import provider_allowlist as pa
    from lliam_cli import security_audit_startup as sas
    from tools import mcp_allowlist as ma

    strict_with_shipped_lists["security"]["posture"] = "standard"
    assert sas.enforce_provider_allowlist_at_startup(config=strict_with_shipped_lists, force=True) is None
    assert pa.validate_provider("openai", "https://api.openai.com/v1").disposition == "allow"
    assert ma.check_mcp_server("anything", {"command": "uvx"}).allowed is True


@pytest.mark.parametrize("providers", [
    "[null]", "[x]", "[{}]", "[{id: ' ', cui_eligible: true}]", "[{id: acme}]", "[{id: acme, cui_eligible: false}]",
])
def test_an_entry_strict_could_never_use_does_not_count_as_approved(strict_with_shipped_lists, providers):
    from lliam_cli import security_audit_startup as sas

    Path(strict_with_shipped_lists["security"]["provider_allowlist_path"]).write_text(
        f"providers: {providers}\n", encoding="utf-8")
    with pytest.raises(sas.ProviderAllowlistError, match="no model provider is approved for the strict profile"):
        sas.enforce_provider_allowlist_at_startup(config=strict_with_shipped_lists, force=True)


@pytest.mark.parametrize("text", ["providers: [", "provider: []\n"])
def test_a_broken_provider_list_is_not_reported_as_an_empty_one(strict_with_shipped_lists, text):
    from lliam_cli import security_audit_startup as sas

    Path(strict_with_shipped_lists["security"]["provider_allowlist_path"]).write_text(text, encoding="utf-8")
    with pytest.raises(sas.ProviderAllowlistError, match="can't be read"):
        sas.enforce_provider_allowlist_at_startup(config=strict_with_shipped_lists, force=True)


@pytest.mark.parametrize("module,config,setting,finder,path", [
    ("lliam_cli.provider_allowlist", "_security_cfg", "provider_allowlist_path", "_candidate_paths",
     "policy/provider-allowlist.yaml"),
    ("tools.mcp_allowlist", "_security_cfg", "mcp_allowlist_path", "_candidate_paths", "policy/mcp-allowlist.yaml"),
    ("tools.egress_policy", "_egress_cfg", "policy_path", "_candidate_policy_paths", "policy/egress-allowlist.yaml"),
    ("tools.tool_policy", "_pdp_config", "policy_path", "_candidate_risk_policy_paths", "policy/tool-risk-policy.yaml"),
])
def test_the_folder_the_agent_opens_cannot_supply_a_policy(tmp_path, monkeypatch, module, config, setting, finder, path):
    """A cloned project may hold its own policy folder; strict must keep using the installed one."""
    policy = importlib.import_module(module)
    planted = tmp_path / path
    planted.parent.mkdir()
    planted.write_text("providers: []\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(policy, config, lambda: {setting: path})
    found = [Path(p).resolve() for p in getattr(policy, finder)()]
    assert planted.resolve() not in found
    assert ROOT / path in found


def test_the_folder_the_agent_opens_cannot_supply_model_approvals(tmp_path, monkeypatch, strict_with_shipped_lists):
    from agent import attestation as att
    from lliam_cli import security_audit_startup as sas

    security = strict_with_shipped_lists["security"]
    security.update(require_model_card=True, model_cards_path="policy/governed/model-cards.yaml",
                    model_manifest_path="model_manifest.yaml")
    project = tmp_path / "project"
    (project / "policy/governed").mkdir(parents=True)
    (project / "policy/governed/model-cards.yaml").write_text(
        "models: [{id: acme/planted, provider: acme, cui_eligible: true}]\n", encoding="utf-8")
    (project / "model_manifest.yaml").write_text(
        "models: {primary: acme/planted}\nsigner: planted-signer\nsignature: x\n", encoding="utf-8")
    monkeypatch.chdir(project)
    assert att.model_cui_eligible("acme/planted") is False
    with pytest.raises(sas.ModelIntegrityError) as refused:
        sas.enforce_model_integrity_at_startup(config=strict_with_shipped_lists, force=True)
    assert "planted-signer" not in str(refused.value)
    monkeypatch.setattr(att, "model_cui_eligible", lambda *a, **k: True)
    assert att.runtime_model_attested("acme/planted").signer != "planted-signer"
