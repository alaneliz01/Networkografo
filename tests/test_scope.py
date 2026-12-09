import pytest

from networkografo.core.scope import ScopeError, check_target, load_scope


@pytest.fixture
def scope(tmp_path):
    path = tmp_path / "scope.toml"
    path.write_text(
        'name = "lab"\nallowed = ["192.168.56.0/24", "10.10.0.0/16"]\nexcluded = ["192.168.56.1/32"]\n',
        encoding="utf-8",
    )
    return load_scope(path)


def test_ip_inside_scope(scope):
    assert check_target(scope, "192.168.56.20") == ("192.168.56.20", [])


def test_ip_outside_scope(scope):
    with pytest.raises(ScopeError, match="outside the authorized scope"):
        check_target(scope, "8.8.8.8")


def test_excluded_ip(scope):
    with pytest.raises(ScopeError):
        check_target(scope, "192.168.56.1")


def test_network_inside_scope(scope):
    assert check_target(scope, "10.10.5.0/24") == ("10.10.5.0/24", [])


def test_network_bigger_than_scope(scope):
    with pytest.raises(ScopeError):
        check_target(scope, "10.0.0.0/8")


def test_network_with_exclusion_inside(scope):
    assert check_target(scope, "192.168.56.0/24") == ("192.168.56.0/24", ["192.168.56.1/32"])


def test_network_fully_excluded(scope):
    with pytest.raises(ScopeError):
        check_target(scope, "192.168.56.1/32")


def test_missing_file(tmp_path):
    with pytest.raises(ScopeError, match="not found"):
        load_scope(tmp_path / "nope.toml")


def test_empty_allowed(tmp_path):
    path = tmp_path / "scope.toml"
    path.write_text("allowed = []\n", encoding="utf-8")
    with pytest.raises(ScopeError, match="at least one"):
        load_scope(path)


def test_invalid_network(tmp_path):
    path = tmp_path / "scope.toml"
    path.write_text('allowed = ["999.1.1.0/24"]\n', encoding="utf-8")
    with pytest.raises(ScopeError, match="Invalid network"):
        load_scope(path)
