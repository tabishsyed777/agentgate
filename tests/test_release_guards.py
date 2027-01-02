import pytest

from agentgate.config import Config


def test_production_settings(monkeypatch):
    monkeypatch.setenv("AGENTGATE_ENV", "production")
    monkeypatch.delenv("AGENTGATE_SECRET", raising=False)
    with pytest.raises(ValueError):
        Config.load()
    monkeypatch.setenv("AGENTGATE_SECRET", "s" * 40)
    monkeypatch.setenv("AGENTGATE_COOKIE_SECURE", "true")
    assert Config.load().security.cookie_secure
