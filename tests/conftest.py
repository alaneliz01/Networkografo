import pytest

from networkgrafo.core import i18n, settings


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    """Tests never depend on the user's own preferences (~/.networkgrafo/settings.json).

    They run in English by default; the Spanish tests switch with i18n.set_lang("es").
    """
    monkeypatch.setattr(settings, "scope_enforced", lambda *args, **kwargs: True)
    monkeypatch.setattr(settings, "language", lambda *args, **kwargs: "en")
    i18n.set_lang(None)
    yield
    i18n.set_lang(None)
