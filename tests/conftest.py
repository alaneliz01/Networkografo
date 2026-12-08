import pytest

from networkografo import settings


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    """Tests never depend on the user's own preferences (~/.networkografo/settings.json)."""
    monkeypatch.setattr(settings, "scope_enforced", lambda *args, **kwargs: True)
    monkeypatch.setattr(settings, "language", lambda *args, **kwargs: "es")
