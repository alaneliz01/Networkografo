import pytest

from networkografo.analysis import ai
from networkografo.analysis.ai import AIError, pick_ollama_model, resolve_provider


def test_auto_uses_ollama_when_running(monkeypatch):
    monkeypatch.setattr(ai, "ollama_models", lambda: ["llama3:latest"])
    assert resolve_provider("auto") == "ollama"


def test_auto_without_ollama_falls_back_to_rules(monkeypatch):
    monkeypatch.setattr(ai, "ollama_models", lambda: None)
    assert resolve_provider("auto") is None


def test_auto_never_picks_claude(monkeypatch):
    monkeypatch.setattr(ai, "ollama_models", lambda: None)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    assert resolve_provider("auto") is None


def test_off_and_explicit_choices():
    assert resolve_provider("off") is None
    assert resolve_provider("claude") == "claude"
    with pytest.raises(AIError):
        resolve_provider("gpt")


def test_pick_ollama_model():
    installed = ["llama3:latest", "llama3.2:latest"]
    assert pick_ollama_model(installed) == "llama3.2:latest"           # default preferred
    assert pick_ollama_model(["llama3:latest"]) == "llama3:latest"       # else what you have
    assert pick_ollama_model(installed, "llama3") == "llama3:latest"     # explicit name
    assert pick_ollama_model(installed, "mistral") is None               # asked but missing
    assert pick_ollama_model([]) is None


def test_ollama_not_running_gives_clear_error(monkeypatch):
    monkeypatch.setattr(ai, "ollama_models", lambda: None)
    with pytest.raises(AIError, match="not running"):
        ai.analyze({"hosts": []}, [], "ollama")


def test_claude_without_credentials_gives_clear_error(monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    import anthropic

    def no_client(*args, **kwargs):
        raise anthropic.AnthropicError("no credentials")

    monkeypatch.setattr(anthropic, "Anthropic", no_client)
    with pytest.raises(AIError, match="ant auth login"):
        ai.analyze({"hosts": []}, [], "claude")
