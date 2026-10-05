from app.config import Config, ConfigManagementApi
from app.features import FEATURES, enabled_features
from tests.test_config import get_test_config


def _config(mock_enabled: bool) -> Config:
    config = get_test_config()
    if mock_enabled:
        config.management_api = ConfigManagementApi(mock_enabled=True, mock_scopes=["scope"])
    return config


def _ids(config: Config) -> list[str]:
    return [feature.id for feature in enabled_features(config)]


def test_all_features_enabled_with_management_api() -> None:
    assert _ids(_config(mock_enabled=False)) == [feature.info.id for feature in FEATURES]


def test_management_api_feature_follows_mock_flag() -> None:
    assert "management_api" in _ids(_config(mock_enabled=False))
    assert "management_api" not in _ids(_config(mock_enabled=True))


def test_feature_ids_are_unique() -> None:
    ids = [feature.info.id for feature in FEATURES]

    assert len(ids) == len(set(ids))
