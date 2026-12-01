"""Unit tests for custom_components.opnsense.update."""

import asyncio
from collections.abc import Callable, MutableMapping
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

from aiopnsense.exceptions import OPNsenseError, OPNsenseTimeoutError
from homeassistant.components.update import UpdateDeviceClass, UpdateEntityDescription
from homeassistant.components.update.const import UpdateEntityFeature
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity import EntityCategory
from homeassistant.helpers.entity_platform import AddEntitiesCallback
import pytest

from custom_components.opnsense.const import (
    CONF_DEVICE_UNIQUE_ID,
    CONF_SYNC_FIRMWARE_UPDATES,
    COORDINATOR,
)
from custom_components.opnsense.update import (
    OPNsenseFirmwareUpdatesAvailableUpdate,
    async_setup_entry,
)
from tests.common import MockConfigEntry


@pytest.fixture
def firmware_install_entity(
    make_config_entry: Callable[..., MockConfigEntry], dummy_coordinator: MagicMock
) -> OPNsenseFirmwareUpdatesAvailableUpdate:
    """Create an update entity with an isolated installation client.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
        dummy_coordinator (MagicMock): Coordinator supplying firmware data.

    Returns:
        OPNsenseFirmwareUpdatesAvailableUpdate: Entity ready to install an update.
    """
    entity = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=make_config_entry({"url": "https://router.example"}),
        coordinator=dummy_coordinator,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    client = MagicMock()
    client.install_firmware = AsyncMock()
    client.system_reboot = AsyncMock()
    object.__setattr__(entity, "_client", client)
    dummy_coordinator.async_request_refresh = AsyncMock()
    dummy_coordinator.data = _firmware_update_state(
        product_version="26.7.7", product_latest="26.7.8", product_series="26.7"
    )
    return entity


@pytest.mark.parametrize(
    ("status", "installed", "latest", "major", "packages", "target"),
    [
        pytest.param("update", "26.7.7", "26.7.8", None, None, "26.7.8", id="minor"),
        pytest.param("update", "26.7.8", "26.7.8_1", None, None, "26.7.8_1", id="hotfix"),
        pytest.param("update", "26.7.8", "26.7.8", None, None, "26.7.8", id="packages"),
        pytest.param("upgrade", "26.7.8", "26.7.8", "27.1", None, "27.1", id="major"),
        pytest.param(
            "update",
            "26.7.8",
            "26.7.8",
            None,
            [{"name": "opnsense", "new_version": "26.7.8_1"}],
            "26.7.8_1",
            id="package-version-overrides-product-latest",
        ),
    ],
)
async def test_async_install_verifies_firmware_through_client(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    status: str,
    installed: str,
    latest: str,
    major: str | None,
    packages: list[dict[str, str]] | None,
    target: str,
) -> None:
    """Delegate installation and refresh only after the client verifies completion.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        status (str): Available firmware action.
        installed (str): Current version.
        latest (str): Advertised latest version.
        major (str | None): Available major version.
        packages (list[dict[str, str]] | None): Actual package upgrade candidates.
        target (str): Actual version expected after installation.
    """
    entity = firmware_install_entity
    entity.coordinator.data = _firmware_update_state(
        product_version=installed,
        product_latest=latest,
        product_series="26.7",
        status=status,
        upgrade_major_version=major,
        upgrade_packages=packages,
    )
    entity.coordinator.data["firmware_update_info"]["needs_reboot"] = "1"
    client: Any = entity._client

    await entity.async_install()

    client.install_firmware.assert_awaited_once_with(status, target_version=target)
    client.system_reboot.assert_not_awaited()
    cast("AsyncMock", entity.coordinator.async_request_refresh).assert_awaited()


@pytest.mark.parametrize("error_type", [OPNsenseError, OPNsenseTimeoutError])
async def test_async_install_reports_failure_without_reboot(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    error_type: type[OPNsenseError],
) -> None:
    """Surface backend installation failures to Home Assistant without rebooting.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        error_type (type[OPNsenseError]): Backend failure to report.
    """
    entity = firmware_install_entity
    client: Any = entity._client
    client.install_firmware.side_effect = error_type("installation did not start")
    entity.coordinator.data["firmware_update_info"]["needs_reboot"] = "1"

    with pytest.raises(
        HomeAssistantError, match="Firmware installation failed: installation did not start"
    ):
        await entity.async_install()

    client.install_firmware.assert_awaited_once()
    client.system_reboot.assert_not_awaited()
    cast("AsyncMock", entity.coordinator.async_request_refresh).assert_not_awaited()


@pytest.mark.parametrize(
    ("major_target", "target_present"),
    [
        pytest.param(None, False, id="missing"),
        pytest.param(None, True, id="none"),
        pytest.param("", True, id="empty"),
        pytest.param("   ", True, id="whitespace"),
        pytest.param(" 27.1", True, id="untrimmed"),
        pytest.param(27.1, True, id="non-string"),
        pytest.param("invalid-version", True, id="invalid-version"),
        pytest.param("26.7.8", True, id="current-version"),
        pytest.param("26.7.7", True, id="older-version"),
    ],
)
async def test_async_install_rejects_invalid_major_upgrade_target(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    major_target: Any,
    target_present: bool,
) -> None:
    """Reject unverifiable or non-newer major upgrades before contacting the client.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        major_target (Any): Raw major-upgrade target to validate.
        target_present (bool): Whether the major target field exists in firmware state.
    """
    entity = firmware_install_entity
    client: Any = entity._client
    entity.coordinator.data = _firmware_update_state(
        product_version="26.7.8",
        product_latest="26.7.8",
        product_series="26.7",
        status="upgrade",
    )
    firmware_update_info: dict[str, Any] = entity.coordinator.data["firmware_update_info"]
    if target_present:
        firmware_update_info["upgrade_major_version"] = major_target

    with pytest.raises(HomeAssistantError, match="major upgrade target"):
        await entity.async_install()

    client.install_firmware.assert_not_awaited()
    client.system_reboot.assert_not_awaited()


@pytest.mark.parametrize(
    ("invalid", "requested_version"),
    [
        pytest.param("state", None, id="missing-state"),
        pytest.param("status", None, id="no-update"),
        pytest.param("target", None, id="missing-target"),
        pytest.param("client", None, id="missing-client"),
        pytest.param(None, "25.1", id="unsupported-requested-version"),
    ],
)
async def test_async_install_rejects_invalid_requests(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    invalid: str | None,
    requested_version: str | None,
) -> None:
    """Reject unavailable or unsupported installations before contacting the client.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        invalid (str | None): Installation prerequisite to invalidate.
        requested_version (str | None): Explicit requested firmware version.
    """
    entity = firmware_install_entity
    client: Any = entity._client
    if invalid == "state":
        coordinator: Any = entity.coordinator
        coordinator.data = None
    elif invalid == "status":
        entity.coordinator.data["firmware_update_info"]["status"] = "none"
    elif invalid == "target":
        entity.coordinator.data["firmware_update_info"]["product"]["product_latest"] = None
    elif invalid == "client":
        object.__setattr__(entity, "_client", None)

    with pytest.raises(HomeAssistantError):
        await entity.async_install(version=requested_version)

    client.install_firmware.assert_not_awaited()
    client.system_reboot.assert_not_awaited()


async def test_async_install_preserves_cancellation(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
) -> None:
    """Propagate cancellation without reporting completion or requesting a reboot.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
    """
    entity = firmware_install_entity
    client: Any = entity._client
    client.install_firmware.side_effect = asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await entity.async_install()

    client.system_reboot.assert_not_awaited()
    cast("AsyncMock", entity.coordinator.async_request_refresh).assert_not_awaited()


def _firmware_update_state(
    *,
    product_version: Any,
    product_latest: Any,
    product_series: Any,
    status: str = "update",
    upgrade_packages: Any = None,
    upgrade_major_version: Any = None,
) -> dict[str, Any]:
    """Build firmware update state for version parsing tests.

    Args:
        product_version (Any): Installed product version value.
        product_latest (Any): Latest product version value.
        product_series (Any): Product series value.
        status (str): Firmware status value.
        upgrade_packages (Any): Optional package check payload.
        upgrade_major_version (Any): Optional major upgrade version.

    Returns:
        dict[str, Any]: Firmware update state with the requested product and status payload.
    """
    firmware_update_info: dict[str, Any] = {
        "product": {
            "product_version": product_version,
            "product_latest": product_latest,
            "product_series": product_series,
        },
        "status": status,
    }
    if upgrade_packages is not None:
        firmware_update_info["product"]["product_check"] = {"upgrade_packages": upgrade_packages}
    if upgrade_major_version is not None:
        firmware_update_info["upgrade_major_version"] = upgrade_major_version
    return {"firmware_update_info": firmware_update_info}


@pytest.mark.parametrize(
    ("installed", "latest", "status", "packages", "major", "expected_state"),
    [
        pytest.param("26.7.6_9", "26.7.6_9", "none", None, None, "off", id="equal-hotfix"),
        pytest.param("26.7.6_10", "26.7.6_9", "none", None, None, "off", id="older-hotfix"),
        pytest.param(
            "26.7.6_10", "26.7.6_9", "update", None, None, "off", id="older-advertised-update"
        ),
        pytest.param("26.7.6_9", "26.7.6_10", "update", None, None, "on", id="newer-hotfix"),
        pytest.param("26.7.6_10", "26.7.7", "update", None, None, "on", id="new-full-release"),
        pytest.param("26.7.6.0_9", "26.7.6_9", "none", None, None, "off", id="equivalent-base"),
        pytest.param(
            "26.7.6_10", "26.7.6.0_9", "none", None, None, "off", id="older-equivalent-base"
        ),
        pytest.param(
            "26.7.6.0_9", "26.7.6_10", "update", None, None, "on", id="newer-equivalent-base"
        ),
        pytest.param("26.7.6_9", "26.7.6_9", "update", None, None, "on", id="package-only"),
        pytest.param(
            "26.7.6_9",
            "26.7.6_9",
            "update",
            [{"name": "opnsense", "new_version": "26.7.6_9"}],
            None,
            "off",
            id="equal-package-version",
        ),
        pytest.param(
            "26.7.6_10",
            "26.7.6_10",
            "update",
            [{"name": "opnsense", "new_version": "26.7.6_9"}],
            None,
            "off",
            id="older-package-version",
        ),
        pytest.param(
            "26.7.6_9",
            "26.7.6_9",
            "update",
            [{"name": "opnsense", "new_version": "26.7.6_10"}],
            None,
            "on",
            id="newer-package-version",
        ),
        pytest.param("26.7.6_10", "26.7.6", "upgrade", None, "27.1", "on", id="major-upgrade"),
        pytest.param(None, "26.7.6_9", "none", None, None, None, id="missing-installed"),
        pytest.param("26.7.6_9", None, "none", None, None, None, id="missing-latest"),
        pytest.param(
            "custom-build", "another-build", "none", None, None, "on", id="unknown-versions"
        ),
    ],
)
def test_firmware_entity_state_compares_raw_hotfix_versions(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    installed: str | None,
    latest: str | None,
    status: str,
    packages: list[dict[str, str]] | None,
    major: str | None,
    expected_state: str | None,
) -> None:
    """Expose real update availability through Home Assistant's entity state.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        installed (str | None): Raw installed firmware version.
        latest (str | None): Raw advertised firmware version.
        status (str): Firmware availability status.
        packages (list[dict[str, str]] | None): Package upgrade candidates.
        major (str | None): Available major firmware version.
        expected_state (str | None): Expected public Home Assistant state.
    """
    entity = firmware_install_entity
    entity.coordinator.data = _firmware_update_state(
        product_version=installed,
        product_latest=latest,
        product_series="26.7",
        status=status,
        upgrade_packages=packages,
        upgrade_major_version=major,
    )
    object.__setattr__(entity, "async_write_ha_state", lambda: None)

    entity._handle_coordinator_update()

    assert entity.state == expected_state
    assert entity.installed_version == installed


@pytest.mark.asyncio
async def test_async_setup_entry_adds_firmware_update_entity_contract(
    hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """async_setup_entry creates the firmware update entity with its public contract.

    Args:
        hass (HomeAssistant): Home Assistant instance hosting the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "test-device-123",
            CONF_SYNC_FIRMWARE_UPDATES: True,
        }
    )
    setattr(entry.runtime_data, COORDINATOR, dummy_coordinator)
    added_entities: list[OPNsenseFirmwareUpdatesAvailableUpdate] = []

    def async_add_entities(
        entities: list[OPNsenseFirmwareUpdatesAvailableUpdate],
        _update_before_add: bool = False,
    ) -> None:
        """Capture entities added by the platform setup callback.

        Args:
            entities (list[OPNsenseFirmwareUpdatesAvailableUpdate]): Registry records exposed to the repair helper.
            _update_before_add (bool): Parameterized update before add used by the add entities scenario.
        """
        added_entities.extend(entities)

    await async_setup_entry(hass, entry, cast("AddEntitiesCallback", async_add_entities))

    assert len(added_entities) == 1
    entity = added_entities[0]
    assert isinstance(entity, OPNsenseFirmwareUpdatesAvailableUpdate)
    assert entity.entity_description.key == "firmware.update_available"
    assert entity.entity_description.name == "Firmware Updates Available"
    assert entity.entity_description.entity_category is EntityCategory.DIAGNOSTIC
    assert entity.entity_description.device_class is UpdateDeviceClass.FIRMWARE
    assert entity.entity_description.entity_registry_enabled_default is True
    assert entity.supported_features == (
        UpdateEntityFeature.INSTALL | UpdateEntityFeature.RELEASE_NOTES
    )


@pytest.mark.asyncio
async def test_async_setup_entry_skips_disabled_firmware_update_sync(
    hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """async_setup_entry should not add firmware entities when sync is disabled.

    Args:
        hass (HomeAssistant): Home Assistant instance hosting the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "test-device-123",
            CONF_SYNC_FIRMWARE_UPDATES: False,
        }
    )
    setattr(entry.runtime_data, COORDINATOR, dummy_coordinator)
    added_entities: list[OPNsenseFirmwareUpdatesAvailableUpdate] = []

    def async_add_entities(
        entities: list[OPNsenseFirmwareUpdatesAvailableUpdate],
        _update_before_add: bool = False,
    ) -> None:
        """Capture entities added by the platform setup callback.

        Args:
            entities (list[OPNsenseFirmwareUpdatesAvailableUpdate]): Registry records exposed to the repair helper.
            _update_before_add (bool): Parameterized update before add used by the add entities scenario.
        """
        added_entities.extend(entities)

    await async_setup_entry(hass, entry, cast("AddEntitiesCallback", async_add_entities))

    assert added_entities == []


@pytest.mark.parametrize(
    "coordinator_data",
    [
        pytest.param(None, id="missing"),
        pytest.param({"firmware_update_info": []}, id="non-mapping-info"),
        pytest.param({"firmware_update_info": {"status": "error"}}, id="error-status"),
        pytest.param({"firmware_update_info": {}}, id="missing-status"),
        pytest.param({"firmware_update_info": {"status": 1}}, id="non-string-status"),
        pytest.param({"firmware_update_info": {"status": ""}}, id="empty-status"),
    ],
)
def test_is_update_available_false_for_missing_or_error_state(
    coordinator_data: dict[str, Any] | None,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """Update entity should be unavailable when firmware update state is unusable.

    Args:
        coordinator_data (dict[str, Any] | None): Parameterized coordinator data used by the test is update available false for missing or error state scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry(
        {
            "url": "https://opnsense.example",
            CONF_DEVICE_UNIQUE_ID: "test-device-123",
        }
    )
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    coord.data = coordinator_data
    ent._handle_coordinator_update()
    assert ent.available is False


@pytest.mark.parametrize(
    "status",
    ["none", "update", "upgrade"],
)
def test_is_update_available_true_for_valid_status(
    status: str,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """Valid firmware statuses should keep the update entity available.

    Args:
        status (str): Parameterized status used by the test is update available true for valid status scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry(
        {
            "url": "https://opnsense.example",
            CONF_DEVICE_UNIQUE_ID: "test-device-123",
        }
    )
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    coord.data = {"firmware_update_info": {"status": status}}
    ent._handle_coordinator_update()
    assert ent.available is True


@pytest.mark.parametrize(
    ("state", "expected_latest"),
    [
        (
            _firmware_update_state(
                product_version="1_0_0",
                product_latest="1_0_0",
                product_series="1.0",
                upgrade_packages=[{"name": "not-opnsense"}],
            ),
            "1_0_0+",
        ),
        (
            _firmware_update_state(
                product_version="1.0.0",
                product_latest="1_0_0",
                product_series="1.0",
                upgrade_packages=[{"name": "opnsense", "new_version": "1_0_1"}],
            ),
            "1_0_1",
        ),
        (
            _firmware_update_state(
                product_version="1_0_0",
                product_latest="1_0_0",
                product_series="1.0",
                upgrade_packages=[{"name": "opnsense", "new_version": ""}],
            ),
            "1_0_0+",
        ),
        (
            _firmware_update_state(
                product_version="1.0.0",
                product_latest="1.0.0",
                product_series="1.0",
                upgrade_packages=[
                    object(),
                    {"name": "opnsense", "new_version": "1.0.1"},
                ],
            ),
            "1.0.1",
        ),
        (
            _firmware_update_state(
                product_version="1.0.0",
                product_latest="1.0.1",
                product_series="1.0",
                upgrade_packages=[
                    object(),
                    {"name": "kernel", "new_version": "1.0.2"},
                    {"name": "opnsense", "new_version": "1.0.2"},
                ],
            ),
            "1.0.2",
        ),
        (
            _firmware_update_state(
                product_version="1_0_0",
                product_latest="1_0_0",
                product_series="1.0",
            ),
            "1_0_0+",
        ),
        (
            _firmware_update_state(
                product_version="v1",
                product_latest=None,
                product_series="s1",
            ),
            None,
        ),
        (
            _firmware_update_state(
                product_version="2_0_0",
                product_latest="2_0_0",
                product_series="2.0",
                status="upgrade",
                upgrade_major_version="2.1.3",
            ),
            "2.1.3",
        ),
        (
            _firmware_update_state(
                product_version="2.0.0",
                product_latest="2.0.0",
                product_series="2.0",
                status="upgrade",
                upgrade_major_version="",
            ),
            "2.0.0",
        ),
    ],
)
def test_handle_coordinator_update_publishes_latest_version(
    state: dict[str, Any],
    expected_latest: str | None,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """Publish the expected latest version across representative firmware payloads.

    Args:
        state (dict[str, Any]): Simulated payload used to exercise the scenario.
        expected_latest (str | None): Expected latest asserted by the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry({"url": "https://opnsense.example"})
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=dummy_coordinator,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()
    expected_published = expected_latest.replace("_", ".") if expected_latest else None
    assert ent.latest_version == expected_published


def test_handle_coordinator_update_sets_attributes(
    make_config_entry: Callable[..., MockConfigEntry], dummy_coordinator: MagicMock
) -> None:
    """_handle_coordinator_update should populate versions and extra attributes.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    state = {
        "firmware_update_info": {
            "status": "update",
            "status_msg": "ok",
            "product": {
                "product_version": "1_0_0",
                "product_latest": "1_0_2",
                "product_series": "2.1",
                "product_name": "OPN",
                "product_nickname": "OPN",
                "product_check": {"upgrade_packages": []},
            },
            "os_version": "os",
            "product_id": "pid",
            "product_target": "pt",
            "upgrade_needs_reboot": "0",
            "needs_reboot": "0",
            "download_size": 123,
            "last_check": 1,
        }
    }
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()
    assert ent.available is True
    assert ent.installed_version == "1_0_0"
    assert ent.latest_version == "1.0.2"
    assert ent.release_summary == "ok"
    attrs = ent.extra_state_attributes
    assert attrs is not None
    assert "opnsense_download_size" in attrs
    assert attrs.get("opnsense_download_size") == 123
    assert attrs.get("opnsense_last_check") == 1


@pytest.mark.parametrize(
    (
        "product_version",
        "product_latest",
        "product_series",
        "upgrade_major_version",
        "expected_url_path",
    ),
    [
        pytest.param("2.0.0", "2_0_1", "2.1", "2.1.3", "community/2.1", id="community"),
        pytest.param("3.0.0", "3_0_1", "2.4", "2.4.1", "business/2.4", id="business"),
        pytest.param("1.9.0", "1_9_1", "1.9", "1.10.3", "business/1.10", id="business-1.10"),
    ],
)
def test_handle_coordinator_update_upgrade_sets_release_url(
    product_version: str,
    product_latest: str,
    product_series: str,
    upgrade_major_version: str,
    expected_url_path: str,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """Upgrade state should compute a release URL and provide release notes.

    This also asserts correct product class derivation from ``product_series``,
    which affects the generated release URL.

    Args:
        product_version (str): Parameterized product version used by the test handle coordinator update upgrade sets release url scenario.
        product_latest (str): Parameterized product latest used by the test handle coordinator update upgrade sets release url scenario.
        product_series (str): Parameterized product series used by the test handle coordinator update upgrade sets release url scenario.
        upgrade_major_version (str): Parameterized upgrade major version used by the test handle coordinator update upgrade sets release url scenario.
        expected_url_path (str): Expected url path asserted by the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    state = {
        "firmware_update_info": {
            "status": "upgrade",
            "product": {
                "product_version": product_version,
                "product_latest": product_latest,
                "product_series": product_series,
            },
            "upgrade_major_version": upgrade_major_version,
        }
    }
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()

    assert ent.latest_version == upgrade_major_version

    assert ent.release_url is not None
    assert expected_url_path in ent.release_url
    assert upgrade_major_version in ent.release_url


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("product_latest_input", "expected_latest_normalized"),
    [("2_0_1", "2.0.1"), ("2.0.1", "2.0.1")],
)
async def test_handle_coordinator_update_update_normalizes_product_latest(
    product_latest_input: str,
    expected_latest_normalized: str,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """When status is 'update', product_latest should be normalized (underscores -> dots).

    Args:
        product_latest_input (str): Parameterized product latest input used by the test handle coordinator update update normalizes product latest scenario.
        expected_latest_normalized (str): Expected latest normalized asserted by the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    state = {
        "firmware_update_info": {
            "status": "update",
            "product": {
                "product_version": "2.0.0",
                "product_latest": product_latest_input,
                "product_series": "2.1",
                "product_check": {"upgrade_packages": []},
            },
        }
    }
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()

    assert ent.latest_version == expected_latest_normalized

    notes = await ent.async_release_notes()
    assert notes is not None
    assert product_latest_input in notes
    assert ent.release_url is not None
    assert "community/2.1" in ent.release_url


@pytest.mark.parametrize(
    ("series", "latest", "changelog_path"),
    [
        ("26.7", "26.7.10p1", "community/26.7/26.7.10"),
        ("26.10", "26.10.0p1", "business/26.10/26.10"),
    ],
)
def test_firmware_patch_release_url(
    firmware_install_entity: OPNsenseFirmwareUpdatesAvailableUpdate,
    series: str,
    latest: str,
    changelog_path: str,
) -> None:
    """Link to the base changelog while retaining the full patch version.

    Args:
        firmware_install_entity (OPNsenseFirmwareUpdatesAvailableUpdate): Update entity.
        series (str): Firmware series advertised by the Firewall.
        latest (str): Patch version from the Firewall's package check.
        changelog_path (str): Path to the base release in the OPNsense changelog.
    """
    entity = firmware_install_entity
    entity.coordinator.data = _firmware_update_state(
        product_version=series,
        product_latest=series,
        product_series=series,
        status="update",
        upgrade_packages=[{"name": "opnsense", "new_version": latest}],
    )
    object.__setattr__(entity, "async_write_ha_state", lambda: None)

    entity._handle_coordinator_update()

    assert entity.latest_version == latest
    assert (
        entity.release_url == f"https://github.com/opnsense/changelog/blob/master/{changelog_path}"
    )


def test_handle_coordinator_update_release_url_fallback_when_product_class_none(
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """An unmapped firmware series should use the OPNsense UI changelog.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "test-device-123",
            "url": "https://opnsense.example",
        }
    )
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )

    state = {
        "firmware_update_info": {
            "status": "update",
            "product": {
                "product_version": "2.0.0",
                "product_latest": "2_0_1",
                "product_series": "25.13",
            },
        }
    }
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._handle_coordinator_update()

    expected = entry.data.get("url") + "/ui/core/firmware#changelog"
    assert ent.release_url == expected


@pytest.mark.parametrize(
    ("state", "latest", "product_version", "expect_exact", "expected"),
    [
        (
            {
                "firmware_update_info": {
                    "status": "update",
                    "product": {"product_name": "OPN", "product_nickname": "OPN"},
                    "status_msg": "msg",
                    "needs_reboot": "1",
                    "all_packages": {"a": 1},
                    "new_packages": [1, 2],
                    "reinstall_packages": [],
                    "remove_packages": [],
                    "upgrade_packages": [1],
                }
            },
            "1_0_1",
            None,
            False,
            "OPN",
        ),
        (
            {
                "firmware_update_info": {
                    "status": "upgrade",
                    "product": {"product_name": "OPN"},
                    "status_msg": "up",
                    "upgrade_needs_reboot": "1",
                }
            },
            "1_2_0",
            "1.2.0",
            False,
            "1_2_0",
        ),
        (
            {"firmware_update_info": {"status": "none", "status_msg": "nothing"}},
            None,
            None,
            True,
            "nothing",
        ),
    ],
)
def test_get_release_notes_variants(
    state: MutableMapping[str, Any],
    latest: str | None,
    product_version: str | None,
    expect_exact: bool,
    expected: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """Parameterize release-notes generation for update/upgrade/default paths.

    Args:
        state (MutableMapping[str, Any]): Simulated payload used to exercise the scenario.
        latest (str | None): Parameterized latest used by the test get release notes variants scenario.
        product_version (str | None): Parameterized product version used by the test get release notes variants scenario.
        expect_exact (bool): Parameterized expect exact used by the test get release notes variants scenario.
        expected (Any): Parameterized expected used by the test get release notes variants scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    notes = ent._get_release_notes(
        state=state, product_latest=latest, product_version=product_version
    )
    if expect_exact:
        assert notes == expected
    else:
        assert notes is not None
        assert expected in notes


def test_get_release_notes_upgrade_uses_target_version_in_header(
    make_config_entry: Callable[..., MockConfigEntry], dummy_coordinator: MagicMock
) -> None:
    """Upgrade release notes should use product_latest as the target version.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    coord = dummy_coordinator
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=coord,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    notes = ent._get_release_notes(
        state={
            "firmware_update_info": {
                "status": "upgrade",
                "product": {"product_name": "OPN"},
                "status_msg": "up",
                "upgrade_needs_reboot": "1",
            }
        },
        product_latest="2_1_0",
        product_version="2.0.0",
    )
    assert notes is not None
    assert "## OPN version 2_1_0" in notes
    assert "2.0.0" not in notes


def test_get_versions_malformed_state_returns_empty_versions(
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """_get_versions returns empty version data for malformed firmware state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=dummy_coordinator,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )

    pv, pl, ps = ent._get_versions({"firmware_update_info": []})
    assert pv is None
    assert pl is None
    assert ps is None


def test_get_release_notes_malformed_state_returns_none(
    make_config_entry: Callable[..., MockConfigEntry],
    dummy_coordinator: MagicMock,
) -> None:
    """_get_release_notes returns None for malformed firmware state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=dummy_coordinator,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )

    assert ent._get_release_notes({"firmware_update_info": []}, None, None) is None


@pytest.mark.asyncio
async def test_async_release_notes_returns_value(
    make_config_entry: Callable[..., MockConfigEntry], dummy_coordinator: MagicMock
) -> None:
    """async_release_notes returns generated release notes when state present.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the config entry under test.
        dummy_coordinator (MagicMock): Coordinator supplying simulated OPNsense data.
    """
    entry = make_config_entry()
    ent = OPNsenseFirmwareUpdatesAvailableUpdate(
        config_entry=entry,
        coordinator=dummy_coordinator,
        entity_description=UpdateEntityDescription(
            key="firmware.update_available", name="Firmware"
        ),
    )
    state = {
        "firmware_update_info": {
            "status": "update",
            "product": {
                "product_version": "1_0_0",
                "product_latest": "1_0_1",
                "product_series": "2.1",
                "product_name": "OPN",
                "product_nickname": "OPN",
                "product_check": {"upgrade_packages": []},
            },
            "status_msg": "ok",
            "needs_reboot": "0",
            "all_packages": ["base", "kernel"],
            "new_packages": [],
            "reinstall_packages": [],
            "remove_packages": [],
            "upgrade_packages": [],
        }
    }
    ent.coordinator.data = state
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()

    val = await ent.async_release_notes()
    assert val is not None
    assert "OPN" in val
    assert "- total affected packages: 2" in val
