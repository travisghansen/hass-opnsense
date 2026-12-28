"""Unit tests for the integration package initialization and lifecycle helpers.

These tests exercise async_setup_entry, migration helpers, update listeners,
and removal/unload behaviors for the hass-opnsense integration.
"""

from collections.abc import Callable
from dataclasses import dataclass
import logging
from typing import Any, Never, cast
from unittest.mock import ANY, AsyncMock, MagicMock, call

from aiopnsense import OPNsenseClient
from aiopnsense.exceptions import (
    OPNsenseBelowMinFirmware,
    OPNsenseConnectionError,
    OPNsenseError,
    OPNsenseInvalidAuth,
    OPNsenseInvalidURL,
    OPNsenseMissingDeviceUniqueID,
    OPNsensePrivilegeMissing,
    OPNsenseSSLError,
    OPNsenseTimeoutError,
    OPNsenseUnknownFirmware,
)
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME, CONF_VERIFY_SSL, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from homeassistant.util import slugify
import pytest

import custom_components.opnsense as init_mod
from custom_components.opnsense.const import (
    CARP_PLATFORMS,
    CONF_DEVICE_TRACKER_ENABLED,
    CONF_DEVICE_UNIQUE_ID,
    CONF_ENTRY_TYPE,
    CONF_GRANULAR_SYNC_OPTIONS,
    CONF_SYNC_FIREWALL_AND_NAT,
    CONF_SYNC_GATEWAYS,
    CONF_SYNC_INTERFACES,
    CONF_SYNC_LIVE_TRAFFIC,
    CONF_SYNC_SPEEDTEST,
    CONF_SYNC_UNBOUND_STATS,
    CONF_TLS_INSECURE,
    COORDINATOR,
    DEVICE_TRACKER_COORDINATOR,
    DOMAIN,
    ENTRY_TYPE_CARP,
    GRANULAR_SYNC_PREFIX,
    LOADED_PLATFORMS,
    OPNSENSE_CLIENT,
    SHOULD_RELOAD,
)
from custom_components.opnsense.migrate import (
    _is_firewall_sync_enabled,
    _migrate_1_to_2,
    _migrate_2_to_3,
    _migrate_3_to_4,
    _migrate_4_to_5,
)
from custom_components.opnsense.repair_reconciliation import (
    REPAIR_MARKER_KEY,
    RepairMarker,
    RepairReconciliationError,
    build_repair_marker,
    parse_repair_marker,
)
from tests.common import MockConfigEntry
from tests.utilities import patch_opnsense_client


@pytest.fixture(autouse=True)
def query_stats_coordinators(monkeypatch: pytest.MonkeyPatch) -> list[MagicMock]:
    """Replace the Query Stats coordinator so setup tests make no DNS reads.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.

    Returns:
        list[MagicMock]: Coordinators created during the test, in creation order.
    """
    created: list[MagicMock] = []

    def _factory(hass: Any, *, config_entry: Any, coordinator: Any, client: Any) -> MagicMock:
        """Create a Query Stats coordinator double.

        Args:
            hass (Any): Home Assistant instance passed by setup.
            config_entry (Any): Config entry passed by setup.
            coordinator (Any): Main coordinator passed by setup.
            client (Any): OPNsense client passed by setup.

        Returns:
            MagicMock: Coordinator double with awaitable refresh and shutdown.
        """
        query_stats_coordinator = MagicMock(
            hass=hass,
            config_entry=config_entry,
            main_coordinator=coordinator,
            client=client,
            async_refresh=AsyncMock(),
            async_shutdown=AsyncMock(),
        )
        created.append(query_stats_coordinator)
        return query_stats_coordinator

    monkeypatch.setattr(init_mod, "OPNsenseQueryStatsCoordinator", _factory)
    return created


@dataclass(slots=True)
class _RegistryEntity:
    """Minimal entity-registry record for migration and listener tests."""

    entity_id: str
    unique_id: str


def _make_valid_setup_client() -> MagicMock:
    """Create a valid OPNsense client mock for setup-entry lifecycle tests.

    Returns:
        MagicMock: Mock client or dependency configured for the scenario.
    """
    client = MagicMock()
    client.validate = AsyncMock(return_value=True)
    client.get_device_unique_id = AsyncMock(return_value="dev1")
    client.get_host_firmware_version = AsyncMock(return_value="99.0")
    client.async_close = AsyncMock(return_value=True)
    return client


# Synthetic thresholds injected at the aiopnsense boundary so firmware-band tests do not depend
# on the thresholds of the installed aiopnsense release.
TEST_FIRMWARE_REQUIREMENTS = OPNsenseClient.FirmwareRequirements(
    minimum="30.1", recommended="30.4.2"
)
FIRMWARE_BELOW_MIN = "30.0"
FIRMWARE_BETWEEN_MIN_AND_RECOMMENDED = "30.3"
FIRMWARE_ABOVE_RECOMMENDED = "99.9"


@pytest.fixture
def firmware_requirements(monkeypatch: pytest.MonkeyPatch) -> OPNsenseClient.FirmwareRequirements:
    """Patch the firmware requirements aiopnsense reports to the integration.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.

    Returns:
        OPNsenseClient.FirmwareRequirements: Requirements the integration receives from aiopnsense.
    """
    monkeypatch.setattr(
        OPNsenseClient,
        "get_firmware_requirements",
        staticmethod(lambda: TEST_FIRMWARE_REQUIREMENTS),
    )
    return TEST_FIRMWARE_REQUIREMENTS


def _firmware_issue_ids(
    device_id: str, requirements: OPNsenseClient.FirmwareRequirements
) -> tuple[str, str]:
    """Return the minimum and recommended firmware repair issue ids for a device.

    Args:
        device_id (str): Device unique id used as the issue id prefix.
        requirements (OPNsenseClient.FirmwareRequirements): Requirements reported by aiopnsense.

    Returns:
        tuple[str, str]: Below-minimum and below-recommended issue ids.
    """
    return (
        f"{device_id}_opnsense_below_min_firmware_{requirements.minimum}",
        f"{device_id}_opnsense_below_recommended_firmware_{requirements.recommended}",
    )


def _make_setup_coordinator() -> MagicMock:
    """Create a coordinator mock that succeeds initial setup and supports shutdown.

    Returns:
        MagicMock: Mock client or dependency configured for the scenario.
    """
    coordinator = MagicMock()
    coordinator.data = {"device_unique_id": "dev1"}
    coordinator.async_config_entry_first_refresh = AsyncMock(return_value=True)
    coordinator.async_shutdown = AsyncMock(return_value=True)
    return coordinator


def test_align_aiopnsense_log_level_mirrors_opnsense_when_unset() -> None:
    """Aiopnsense should inherit the integration debug level when not configured."""
    opnsense_logger = logging.getLogger("custom_components.opnsense")
    aiopnsense_logger = logging.getLogger("aiopnsense")
    aiopnsense_helper_logger = logging.getLogger("aiopnsense.helpers")
    original_opnsense_level = opnsense_logger.level
    original_aiopnsense_level = aiopnsense_logger.level
    original_aiopnsense_helper_level = aiopnsense_helper_logger.level

    try:
        opnsense_logger.setLevel(logging.DEBUG)
        aiopnsense_logger.setLevel(logging.NOTSET)
        aiopnsense_helper_logger.setLevel(logging.NOTSET)

        init_mod._align_aiopnsense_log_level()

        assert aiopnsense_logger.level == logging.DEBUG
        assert aiopnsense_helper_logger.getEffectiveLevel() == logging.DEBUG
    finally:
        opnsense_logger.setLevel(original_opnsense_level)
        aiopnsense_logger.setLevel(original_aiopnsense_level)
        aiopnsense_helper_logger.setLevel(original_aiopnsense_helper_level)


@pytest.mark.parametrize(
    ("opnsense_level", "aiopnsense_level", "expected_level"),
    [
        pytest.param(logging.DEBUG, logging.WARNING, logging.WARNING, id="explicit-aiopnsense"),
        pytest.param(logging.NOTSET, logging.NOTSET, logging.NOTSET, id="both-unset"),
    ],
)
def test_align_aiopnsense_log_level_preserves_setting(
    opnsense_level: int,
    aiopnsense_level: int,
    expected_level: int,
) -> None:
    """Aiopnsense logger settings should remain authoritative when already set.

    Args:
        opnsense_level (int): Log level configured for the integration logger.
        aiopnsense_level (int): Log level configured for the aiopnsense logger.
        expected_level (int): Effective logger level expected by the scenario.
    """
    opnsense_logger = logging.getLogger("custom_components.opnsense")
    aiopnsense_logger = logging.getLogger("aiopnsense")
    original_opnsense_level = opnsense_logger.level
    original_aiopnsense_level = aiopnsense_logger.level

    try:
        opnsense_logger.setLevel(opnsense_level)
        aiopnsense_logger.setLevel(aiopnsense_level)

        init_mod._align_aiopnsense_log_level()

        assert aiopnsense_logger.level == expected_level
    finally:
        opnsense_logger.setLevel(original_opnsense_level)
        aiopnsense_logger.setLevel(original_aiopnsense_level)


@pytest.mark.asyncio
async def test_async_setup_entry_success(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should succeed with valid client and coordinator.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client())
    # use shared coordinator capture fixture
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    # create a minimal config entry using the shared helper so all fields
    # (data, options, title, entry_id, unique_id, listeners) are set
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    # use migration fixture which may wrap the real hass or provide a MagicMock
    hass = cast("MagicMock", ph_hass)
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)  # type: ignore[method-assign]
    hass.config_entries.async_reload = AsyncMock()  # type: ignore[method-assign]

    # ensure hass.data is a real dict for the integration to populate
    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    assert DOMAIN in hass.data and entry.entry_id in hass.data[DOMAIN]


@pytest.mark.asyncio
async def test_async_setup_entry_validates_client_before_probes(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should validate the client before device/firmware probes.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    probe_calls: list[str] = []
    client = MagicMock()
    client.name = "test-router"
    client.validate = AsyncMock(side_effect=lambda: probe_calls.append("validate"))

    async def _get_device_unique_id(expected_id: str | None = None) -> str:
        """Return test router Device ID after recording probe ordering.

        Returns:
            str: Synthetic identifier, URL, or text exposed by the test double.

        Args:
            expected_id (str | None): Identifier expected from the lookup.
        """
        probe_calls.append("get_device_unique_id")
        return "dev1"

    async def _get_host_firmware_version() -> str:
        """Return test firmware after recording probe ordering.

        Returns:
            str: Synthetic identifier, URL, or text exposed by the test double.
        """
        probe_calls.append("get_host_firmware_version")
        return "99.0"

    client.get_device_unique_id = _get_device_unique_id
    client.get_host_firmware_version = _get_host_firmware_version
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Return the probe-tracking client used by this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.

        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = cast("MagicMock", ph_hass)
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    assert probe_calls == [
        "validate",
        "get_device_unique_id",
        "get_host_firmware_version",
    ]
    assert entry.runtime_data.device_unique_id == "dev1"
    expected_platforms = [Platform.SENSOR, Platform.SWITCH, Platform.BINARY_SENSOR, Platform.UPDATE]
    assert entry.runtime_data.loaded_platforms == expected_platforms


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sync_live_traffic", "sync_interfaces", "should_start"),
    [
        pytest.param(True, True, True, id="enabled"),
        pytest.param(None, True, True, id="enabled-default-live-traffic"),
        pytest.param(False, True, False, id="disabled-live-traffic-flag"),
        pytest.param(True, False, False, id="disabled-missing-interfaces"),
    ],
)
async def test_async_setup_entry_live_traffic_coordinator_startup_cases(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    sync_live_traffic: bool | None,
    sync_interfaces: bool,
    should_start: bool,
) -> None:
    """Live traffic coordinator creation/launch should honor live and interface toggles.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        sync_live_traffic (bool | None): Whether live-traffic synchronization is enabled.
        sync_interfaces (bool): Whether interface synchronization is enabled.
        should_start (bool): Whether the startup event should trigger setup.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client())
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    live_traffic_instances: list[Any] = []

    def _live_factory(**_kwargs: Any) -> Any:
        """Create and return a fake live-traffic coordinator.

        Args:
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: A fake coordinator with `async_start` and `async_shutdown` mocks.
        """
        live = MagicMock()
        live.async_start = AsyncMock(return_value=True)
        live.async_shutdown = AsyncMock(return_value=True)
        live_traffic_instances.append(live)
        return live

    monkeypatch.setattr(init_mod, "OPNsenseLiveTrafficCoordinator", _live_factory)

    entry_data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
        CONF_DEVICE_UNIQUE_ID: "dev1",
        CONF_SYNC_INTERFACES: sync_interfaces,
    }
    if sync_live_traffic is not None:
        entry_data[CONF_SYNC_LIVE_TRAFFIC] = sync_live_traffic

    entry = make_config_entry(
        data=entry_data,
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )

    hass = cast("MagicMock", ph_hass)
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()

    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    if should_start:
        assert len(live_traffic_instances) == 1
        assert entry.runtime_data.live_traffic_coordinator is live_traffic_instances[0]
        live_traffic_instances[0].async_start.assert_awaited_once()
    else:
        assert not live_traffic_instances
        assert entry.runtime_data.live_traffic_coordinator is None


@pytest.mark.asyncio
async def test_async_setup_entry_shuts_down_live_traffic_coordinator_when_forwarding_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    fake_client: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Live coordinator should be started after first refresh and shutdown on setup failure.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client())
    live_traffic_setup_events: list[str] = []

    coordinator = _make_setup_coordinator()

    async def _main_first_refresh() -> bool:
        """Simulate a successful first refresh of the main coordinator.

        Returns:
            bool: ``True`` when the first refresh is successful.
        """
        live_traffic_setup_events.append("main_refresh")
        return True

    coordinator.async_config_entry_first_refresh = AsyncMock(side_effect=_main_first_refresh)

    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    def _live_factory(**_kwargs: Any) -> Any:
        """Create and return a fake live-traffic coordinator.

        Args:
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: A fake coordinator with `async_start` and `async_shutdown` mocks.
        """
        live = MagicMock()

        async def _start() -> None:
            """Record that live traffic startup was invoked."""
            live_traffic_setup_events.append("live_start")

        async def _shutdown() -> None:
            """Record that live traffic shutdown was invoked."""
            live_traffic_setup_events.append("live_shutdown")

        live.async_start = AsyncMock(side_effect=_start)
        live.async_shutdown = AsyncMock(side_effect=_shutdown)
        return live

    monkeypatch.setattr(init_mod, "OPNsenseLiveTrafficCoordinator", _live_factory)

    async def _platform_forward_failure(*_args: Any, **_kwargs: Any) -> None:
        """Raise an error to emulate platform forwarding failures.

        Args:
            _args (Any): Additional positional arguments accepted by the test double.
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Raises:
            RuntimeError: Simulated platform forwarding failure.
        """
        live_traffic_setup_events.append("platform_forward")
        raise RuntimeError("platform forwarding failed")

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: True,
            CONF_SYNC_LIVE_TRAFFIC: True,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )

    hass = cast("MagicMock", ph_hass)
    hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=_platform_forward_failure
    )
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}
    client = fake_client()()
    client.async_close = AsyncMock(
        side_effect=lambda: live_traffic_setup_events.append("client_close")
    )
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    with pytest.raises(RuntimeError, match="platform forwarding failed"):
        await init_mod.async_setup_entry(hass, entry)

    assert live_traffic_setup_events == [
        "main_refresh",
        "live_start",
        "platform_forward",
        "live_shutdown",
        "client_close",
    ]


@pytest.mark.asyncio
async def test_async_setup_entry_carp_entry_uses_identity_less_runtime(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP entries use identity-less coordinator state and Sensor-only platform setup.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    validate_calls: list[dict[str, Any]] = []
    create_calls: dict[str, Any] = {}
    client = MagicMock()
    client.get_host_firmware_version = AsyncMock(return_value="99.0")

    async def _validate(**kwargs: Any) -> bool:
        """Record setup validation kwargs and return successful validation.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            bool: Success or match result produced by the simulated operation.
        """
        validate_calls.append(kwargs)
        return True

    client.validate = _validate
    client.get_device_unique_id = AsyncMock(return_value="ignore-me")
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Record how the client factory is called and return the fake client.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        create_calls.update(kwargs)
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)

    captured = {}

    class _CarpCoordinator:
        """Fake coordinator used to exercise CARP setup without polling."""

        def __init__(self, **kwargs: Any) -> None:
            """Capture coordinator construction kwargs for CARP assertions.

            Args:
                kwargs (Any): Additional keyword arguments accepted by the test double.
            """
            captured.update(kwargs)
            self.data = {"carp": {"interfaces": [{"vhid": 1, "subnet": "192.0.2.1"}]}}

        async def async_config_entry_first_refresh(self) -> bool:
            """Complete the coordinator's initial refresh protocol.

            Returns:
                bool: Success or match result produced by the simulated operation.
            """
            return True

        async def async_shutdown(self) -> bool:
            """Complete the coordinator's shutdown protocol.

            Returns:
                bool: Success or match result produced by the simulated operation.
            """
            return True

    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", _CarpCoordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )

    hass = cast("MagicMock", ph_hass)
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)  # type: ignore[method-assign]
    hass.config_entries.async_reload = MagicMock()  # type: ignore[method-assign]
    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    assert create_calls.get("hass") is hass
    assert create_calls.get("config_entry") is entry
    assert create_calls.get("throw_errors", False) is False
    assert captured["device_unique_id"] is None
    assert captured["config_entry"] is entry
    assert validate_calls == [{"require_device_id": False}]
    client.get_device_unique_id.assert_not_awaited()
    client.get_host_firmware_version.assert_not_awaited()

    assert entry.runtime_data.device_unique_id is None
    assert entry.runtime_data.loaded_platforms == CARP_PLATFORMS
    assert entry.runtime_data.device_tracker_coordinator is None
    assert hass.config_entries.async_forward_entry_setups.await_count == 1  # type: ignore[union-attr]
    hass.config_entries.async_forward_entry_setups.assert_awaited_with(entry, [Platform.SENSOR])  # type: ignore[union-attr]


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [OPNsenseBelowMinFirmware, OPNsenseUnknownFirmware])
async def test_async_setup_entry_carp_validation_firmware_errors_fail_setup(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    exc: type[Exception],
) -> None:
    """CARP setup must fail fast on firmware validation exceptions.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        exc (type[Exception]): Exception supplied to the simulated context exit.
    """
    coordinator = AsyncMock()
    coordinator.async_config_entry_first_refresh = AsyncMock(return_value=True)
    coordinator.async_shutdown = AsyncMock(return_value=True)
    coordinator.data = {"carp": {"interfaces": [{"vhid": 1, "subnet": "192.0.2.1"}]}}
    coordinator_factory = MagicMock(return_value=coordinator)
    client = MagicMock()
    client.validate = AsyncMock(side_effect=exc("firmware"))
    client.async_close = AsyncMock(return_value=True)
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", coordinator_factory)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )

    hass = ph_hass
    hass.data = {}
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)

    with pytest.raises(exc):
        await init_mod.async_setup_entry(hass, entry)

    coordinator_factory.assert_not_called()
    hass.config_entries.async_forward_entry_setups.assert_not_awaited()
    client.async_close.assert_awaited_once()


@pytest.mark.parametrize(
    "exc",
    [OPNsenseTimeoutError, OPNsenseConnectionError, TimeoutError],
    ids=["timeout", "connection", "raw-timeout"],
)
@pytest.mark.asyncio
async def test_async_setup_entry_carp_entry_retries_on_transient_validation_failures(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    exc: type[BaseException],
) -> None:
    """CARP setup should retry on transient validation transport failures.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
    """
    client = MagicMock()
    client.validate = AsyncMock(side_effect=exc("transient"))
    client.async_close = AsyncMock(return_value=True)

    create_client = MagicMock(return_value=client)
    coordinator_factory = MagicMock()
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", coordinator_factory)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )

    hass = cast("MagicMock", ph_hass)
    hass.data = {}

    with pytest.raises(ConfigEntryNotReady):
        await init_mod.async_setup_entry(hass, entry)

    coordinator_factory.assert_not_called()
    create_client.assert_called_once()
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_setup_entry_carp_reraises_connection_error_subclass(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP setup must preserve specialized connection failures.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """

    class SpecializedConnectionError(OPNsenseConnectionError):
        """Connection failure carrying more specific client semantics."""

    client = MagicMock()
    client.validate = AsyncMock(side_effect=SpecializedConnectionError("specialized"))
    client.async_close = AsyncMock(return_value=True)
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    hass = cast("MagicMock", ph_hass)
    hass.data = {}

    with pytest.raises(SpecializedConnectionError, match="specialized"):
        await init_mod.async_setup_entry(hass, entry)

    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "initial_data",
    [
        {},
        {"carp": {}},
        {"carp": {"interfaces": []}},
        {"carp": {"interfaces": [{}]}},
    ],
)
async def test_async_setup_entry_carp_requires_usable_initial_vip_inventory(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    initial_data: dict[str, Any],
) -> None:
    """CARP setup should retry when the first refresh has no usable VIP inventory.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        initial_data (dict[str, Any]): Initial configuration data submitted to the flow.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    coordinator.data = initial_data
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    hass = ph_hass
    hass.data = {DOMAIN: {entry.entry_id: client}}
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)

    with pytest.raises(ConfigEntryNotReady, match="usable CARP VIP"):
        await init_mod.async_setup_entry(hass, entry)

    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.entry_id not in hass.data.get(DOMAIN, {})
    hass.config_entries.async_forward_entry_setups.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "interface",
    [
        {"vhid": 1, "subnet": "192.0.2.1"},
        {"vhid": " 2 ", "subnet": " 192.0.2.2 "},
    ],
)
async def test_async_setup_entry_carp_accepts_usable_initial_vip_inventory(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    interface: dict[str, Any],
) -> None:
    """CARP setup should forward platforms when the first inventory has a usable VIP.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        interface (dict[str, Any]): Synthetic interface record returned by the client.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    coordinator.data = {"carp": {"interfaces": [interface]}}
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    hass = ph_hass
    hass.data = {}
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)

    assert await init_mod.async_setup_entry(hass, entry) is True

    coordinator.async_shutdown.assert_not_awaited()
    client.async_close.assert_not_awaited()
    hass.config_entries.async_forward_entry_setups.assert_awaited_once_with(
        entry, [Platform.SENSOR]
    )


@pytest.mark.asyncio
async def test_async_setup_entry_carp_first_refresh_failure_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP setup should stop its coordinator, close the client, and remove hass data.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    coordinator.async_config_entry_first_refresh.side_effect = RuntimeError("refresh failed")
    coordinator.data = {"carp": {"interfaces": [{"vhid": 1, "subnet": "192.0.2.1"}]}}
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    hass = ph_hass
    hass.data = {DOMAIN: {entry.entry_id: client}}
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)

    with pytest.raises(RuntimeError, match="refresh failed"):
        await init_mod.async_setup_entry(hass, entry)

    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.entry_id not in hass.data.get(DOMAIN, {})
    hass.config_entries.async_forward_entry_setups.assert_not_awaited()


@pytest.mark.asyncio
async def test_async_setup_entry_carp_platform_forward_failure_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP platform-forward failures should clean up runtime state and the client.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    coordinator.data = {"carp": {"interfaces": [{"vhid": 1, "subnet": "192.0.2.1"}]}}
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    remove_listener = MagicMock()
    entry.add_update_listener = MagicMock(return_value=remove_listener)
    entry.async_on_unload = MagicMock(return_value=None)
    hass = ph_hass
    hass.data = {}
    hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=RuntimeError("CARP platform forwarding failed")
    )

    with pytest.raises(RuntimeError, match="CARP platform forwarding failed"):
        await init_mod.async_setup_entry(hass, entry)

    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    entry.add_update_listener.assert_not_called()
    entry.async_on_unload.assert_not_called()
    remove_listener.assert_not_called()
    assert entry.entry_id not in hass.data.get(DOMAIN, {})
    assert entry.runtime_data is None


@pytest.mark.asyncio
async def test_async_setup_entry_carp_registers_update_listener_after_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP update-listener registration should follow platform forwarding.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    call_order: list[str] = []
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    coordinator.data = {"carp": {"interfaces": [{"vhid": 1, "subnet": "192.0.2.1"}]}}
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    remove_listener = MagicMock()

    def _add_update_listener(listener: Any) -> MagicMock:
        """Record listener registration and return its removal callback.

        Returns:
            MagicMock: Mock client or dependency configured for the scenario.

        Args:
            listener (Any): Update listener registered by the integration.
        """
        call_order.append("add_listener")
        return remove_listener

    def _async_on_unload(unregister: MagicMock) -> None:
        """Record unload-callback registration.

        Args:
            unregister (MagicMock): Whether the listener should be unregistered.
        """
        call_order.append("async_on_unload")

    entry.add_update_listener = MagicMock(side_effect=_add_update_listener)
    entry.async_on_unload = MagicMock(side_effect=_async_on_unload)

    async def _forward_entry_setups(*_args: Any, **_kwargs: Any) -> bool:
        """Record CARP platform forwarding and report success.

        Args:
            _args (Any): Additional positional arguments accepted by the test double.
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            bool: Success or match result produced by the simulated operation.
        """
        call_order.append("forward")
        return True

    hass = ph_hass
    hass.data = {}
    hass.config_entries.async_forward_entry_setups = AsyncMock(side_effect=_forward_entry_setups)

    assert await init_mod.async_setup_entry(hass, entry) is True

    assert call_order == ["forward", "add_listener", "async_on_unload", "async_on_unload"]
    entry.add_update_listener.assert_called_once_with(init_mod._async_update_listener)
    assert entry.async_on_unload.call_count == 2
    entry.async_on_unload.assert_any_call(remove_listener)
    remove_listener.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        pytest.param(OPNsenseError("boom"), id="generic"),
    ],
)
async def test_async_setup_entry_closes_client_when_validation_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    error: OPNsenseError,
) -> None:
    """async_setup_entry should close a constructed client when validation fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        error (OPNsenseError): Failure raised by the simulated operation.
    """
    client = MagicMock()
    client.validate = AsyncMock(side_effect=error)
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Return the validation-failing client for this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    with pytest.raises(type(error), match=str(error)):
        await init_mod.async_setup_entry(hass, entry)

    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_setup_entry_retries_raw_validation_timeout(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Setup should close the client and retry a raw validation timeout.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = MagicMock()
    client.validate = AsyncMock(side_effect=TimeoutError)
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Return the timeout-raising client for this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    with pytest.raises(ConfigEntryNotReady, match="validation timed out"):
        await init_mod.async_setup_entry(hass, entry)

    client.async_close.assert_awaited_once()


@pytest.mark.parametrize(
    "exc", [OPNsenseTimeoutError, OPNsenseConnectionError], ids=["timeout", "connection"]
)
@pytest.mark.asyncio
async def test_async_setup_entry_retries_on_transient_validation_failures(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    exc: type[BaseException],
) -> None:
    """Transient validation connection failures should trigger ConfigEntryNotReady.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
    """
    client = MagicMock()
    client.validate = AsyncMock(side_effect=exc("timed out"))
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Return the timeout-raising client for this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    monkeypatch.setattr(
        hass.config_entries, "async_forward_entry_setups", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(hass.config_entries, "async_reload", AsyncMock())
    hass.data.clear()

    with pytest.raises(ConfigEntryNotReady):
        await init_mod.async_setup_entry(hass, entry)

    client.async_close.assert_awaited_once()


@pytest.mark.parametrize(
    "exc",
    [
        OPNsenseInvalidAuth,
        OPNsensePrivilegeMissing,
        OPNsenseSSLError,
        OPNsenseInvalidURL,
    ],
    ids=[
        "invalid_auth",
        "privilege_missing",
        "ssl_error",
        "invalid_url",
    ],
)
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure_method", ["validate", "get_device_unique_id", "get_host_firmware_version"]
)
async def test_async_setup_entry_does_not_retry_non_transient_validation_failures(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    exc: type[BaseException],
    failure_method: str,
) -> None:
    """Non-transient startup failures should bubble as hard errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
        failure_method (str): Startup client method that raises the non-transient error.
    """
    client = _make_valid_setup_client()
    getattr(client, failure_method).side_effect = exc("invalid")
    client.async_close = AsyncMock(return_value=True)

    def _create_client(**kwargs: Any) -> Any:
        """Return the auth-failing client for this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    monkeypatch.setattr(
        hass.config_entries, "async_forward_entry_setups", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(hass.config_entries, "async_reload", AsyncMock())
    hass.data.clear()

    with pytest.raises(exc):
        await init_mod.async_setup_entry(hass, entry)

    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure_step",
    [
        "validate",
        "device_probe",
        "firmware_probe",
    ],
)
async def test_async_setup_entry_with_repair_marker_recreates_issue_on_early_probe_failures(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    failure_step: str,
) -> None:
    """A valid repair marker should create its mismatch issue before probe failures.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        failure_step (str): Setup phase configured to fail.
    """
    create_client = _make_valid_setup_client()
    if failure_step == "validate":
        create_client.validate = AsyncMock(side_effect=OPNsenseTimeoutError("validate timeout"))
    elif failure_step == "device_probe":
        create_client.get_device_unique_id = AsyncMock(
            side_effect=OPNsenseConnectionError("probe timeout")
        )
    else:
        create_client.get_host_firmware_version = AsyncMock(
            side_effect=OPNsenseConnectionError("firmware check timeout")
        )

    def _create_client(**kwargs: Any) -> Any:
        """Return the marker-aware client used by this setup failure test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        del kwargs
        return create_client

    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        _create_client,
    )
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: {
                "version": 1,
                "old_device_id": "old-dev",
                "new_device_id": "dev1",
            },
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )

    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_reload = MagicMock()
    ph_hass.data = {}
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    if failure_step == "validate":
        with pytest.raises(ConfigEntryNotReady, match="validation timed out"):
            await init_mod.async_setup_entry(ph_hass, entry)
    elif failure_step == "device_probe":
        with pytest.raises(ConfigEntryNotReady, match="setup could not connect"):
            await init_mod.async_setup_entry(ph_hass, entry)
    else:
        with pytest.raises(ConfigEntryNotReady, match="setup could not connect"):
            await init_mod.async_setup_entry(ph_hass, entry)

    ph_hass.config_entries.async_forward_entry_setups.assert_not_awaited()
    assert create_issue.call_count >= 1
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["translation_key"] == "device_id_mismatched"
    assert issue_kwargs["translation_placeholders"] == {
        "entry_title": entry.title,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    assert entry.entry_id not in ph_hass.data.get(DOMAIN, {})
    if failure_step == "validate":
        coordinator.async_shutdown.assert_not_awaited()
        assert entry.runtime_data is not None
    else:
        assert entry.runtime_data is None
        coordinator.async_shutdown.assert_awaited_once()
    create_client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure_step", "error_type"),
    [
        ("device", OPNsenseConnectionError),
        ("device", OPNsenseTimeoutError),
        ("device", TimeoutError),
        ("device", None),
        ("firmware", OPNsenseConnectionError),
        ("firmware", OPNsenseTimeoutError),
        ("firmware", TimeoutError),
        ("main_refresh", None),
        ("tracker_refresh", None),
    ],
)
async def test_async_setup_entry_recovers_after_incomplete_startup(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    failure_step: str,
    error_type: type[Exception] | None,
) -> None:
    """Incomplete startup must release resources and allow a later setup to succeed.

    Args:
        monkeypatch (pytest.MonkeyPatch): Fixture used to replace API dependencies.
        ph_hass (HomeAssistant): Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
        failure_step (str): Probe or coordinator that fails on the first attempt.
        error_type (type[Exception] | None): Raised failure, or a suppressed missing result.
    """
    client = _make_valid_setup_client()
    main = _make_setup_coordinator()
    tracker = _make_setup_coordinator()
    if failure_step in {"device", "firmware"}:
        method = (
            client.get_device_unique_id
            if failure_step == "device"
            else client.get_host_firmware_version
        )
        if error_type is None:
            method.return_value = None
        else:
            method.side_effect = error_type("router is starting")
    elif failure_step == "main_refresh":
        main.data = {}
    else:
        tracker.data = {}

    create_client = MagicMock(return_value=client)
    create_coordinator = MagicMock(side_effect=[main, tracker])
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", create_coordinator)
    forward = AsyncMock()
    monkeypatch.setattr(ph_hass.config_entries, "async_forward_entry_setups", forward)
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: failure_step == "tracker_refresh"},
    )

    with pytest.raises(ConfigEntryNotReady):
        await init_mod.async_setup_entry(ph_hass, entry)
    forward.assert_not_awaited()
    assert entry.runtime_data is None
    assert entry.entry_id not in ph_hass.data.get(DOMAIN, {})
    client.async_close.assert_awaited_once()
    main.async_shutdown.assert_awaited_once()
    if failure_step == "tracker_refresh":
        tracker.async_shutdown.assert_awaited_once()

    recovered_client = _make_valid_setup_client()
    recovered_main = _make_setup_coordinator()
    recovered_tracker = _make_setup_coordinator()
    create_client.return_value = recovered_client
    create_coordinator.side_effect = [recovered_main, recovered_tracker]
    assert await init_mod.async_setup_entry(ph_hass, entry) is True
    forward.assert_awaited_once()
    assert isinstance(entry.runtime_data, init_mod.OPNsenseData)
    assert entry.runtime_data.opnsense_client is recovered_client
    recovered_client.async_close.assert_not_awaited()


@pytest.mark.asyncio
async def test_async_setup_entry_continues_when_firmware_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Continue setup when validation and the firmware probe cannot identify the version.

    Args:
        monkeypatch (pytest.MonkeyPatch): Fixture used to replace API dependencies.
        ph_hass (HomeAssistant): Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
        caplog (pytest.LogCaptureFixture): Captured logs for warning verification.
    """
    client = _make_valid_setup_client()
    client.validate = AsyncMock(side_effect=OPNsenseUnknownFirmware("version endpoint missing"))
    client.get_host_firmware_version = AsyncMock(return_value=None)
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        lambda **_kwargs: client,
    )
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)
    forward = AsyncMock()
    monkeypatch.setattr(ph_hass.config_entries, "async_forward_entry_setups", forward)
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )

    with caplog.at_level(logging.WARNING, logger="custom_components.opnsense"):
        assert await init_mod.async_setup_entry(ph_hass, entry) is True

    assert "Unable to confirm OPNsense Firmware version" in caplog.text
    create_issue.assert_not_called()
    forward.assert_awaited_once()
    client.async_close.assert_not_awaited()


@pytest.mark.asyncio
async def test_async_setup_entry_retries_empty_real_coordinator_refresh(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    fake_client: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """A lost connection after the probe must retry even if first refresh returns normally.

    Args:
        monkeypatch (pytest.MonkeyPatch): Fixture used to replace the API client.
        ph_hass (HomeAssistant): Home Assistant test instance.
        fake_client (Any): Client factory replacing external API operations.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
    """
    client = fake_client()()
    client.get_device_unique_id = AsyncMock(side_effect=["dev1", None, "dev1", "dev1"])
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )
    forward = AsyncMock()
    monkeypatch.setattr(ph_hass.config_entries, "async_forward_entry_setups", forward)
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    entry._async_set_state(ph_hass, ConfigEntryState.SETUP_IN_PROGRESS, None)

    with pytest.raises(ConfigEntryNotReady, match="no usable data"):
        await init_mod.async_setup_entry(ph_hass, entry)
    forward.assert_not_awaited()
    client.async_close.assert_awaited_once()
    assert entry.runtime_data is None

    assert await init_mod.async_setup_entry(ph_hass, entry) is True
    forward.assert_awaited_once()
    assert isinstance(entry.runtime_data, init_mod.OPNsenseData)
    assert entry.runtime_data.coordinator.data["device_unique_id"] == "dev1"
    await entry.runtime_data.coordinator.async_shutdown()
    await client.async_close()


@pytest.mark.asyncio
async def test_async_setup_entry_reraises_client_creation_error(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should re-raise client creation errors before close handling.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """

    def _create_client(**kwargs: Any) -> Any:
        """Raise a backend error before a client instance exists.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.

        Raises:
            OPNsenseError: Always raised to simulate client creation failure.
        """
        raise OPNsenseError("boom")

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    with pytest.raises(OPNsenseError):
        await init_mod.async_setup_entry(hass, entry)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error_type", "message"),
    [
        pytest.param(OPNsenseBelowMinFirmware, "boom", id="below-minimum-firmware"),
        pytest.param(
            OPNsenseMissingDeviceUniqueID,
            "unable to determine Device ID",
            id="missing-device-id",
        ),
    ],
)
async def test_async_setup_entry_continues_after_ignored_validation_error(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    error_type: type[OPNsenseError],
    message: str,
) -> None:
    """async_setup_entry should keep probing after ignored validation exceptions.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        error_type (type[OPNsenseError]): Exception class expected from the scenario.
        message (str): Log or exception message expected by the scenario.
    """
    probe_calls: list[str] = []
    client = MagicMock()
    client.name = "test-router"
    client.validate = AsyncMock(side_effect=error_type(message))
    client.async_close = AsyncMock(return_value=True)

    async def _get_device_unique_id(expected_id: str | None = None) -> str:
        """Return test router Device ID after recording probe ordering.

        Returns:
            str: Synthetic identifier, URL, or text exposed by the test double.

        Args:
            expected_id (str | None): Identifier expected from the lookup.
        """
        probe_calls.append("get_device_unique_id")
        return "dev1"

    async def _get_host_firmware_version() -> str:
        """Return test firmware after recording probe ordering.

        Returns:
            str: Synthetic identifier, URL, or text exposed by the test double.
        """
        probe_calls.append("get_host_firmware_version")
        return "99.0"

    client.get_device_unique_id = _get_device_unique_id
    client.get_host_firmware_version = _get_host_firmware_version

    def _create_client(**kwargs: Any) -> Any:
        """Return the firmware-failing client for this setup-entry test.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return client

    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", _create_client)
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    assert probe_calls == [
        "get_device_unique_id",
        "get_host_firmware_version",
    ]
    client.async_close.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored_device_id", "router_device_id", "should_create_issue", "setup_succeeds"),
    [
        pytest.param("dev1", "other", True, False, id="mismatch"),
        pytest.param("dev1", None, False, True, id="missing-router-id"),
        pytest.param("dev1", "", False, True, id="blank-router-id"),
        pytest.param("dev1", "   ", False, True, id="whitespace-router-id"),
        pytest.param("dev1", 123, False, True, id="non-string-router-id"),
        pytest.param("", "valid-router-id", False, False, id="blank-stored-id"),
        pytest.param(123, "valid-router-id", False, False, id="non-string-stored-id"),
    ],
)
async def test_async_setup_entry_device_id_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    stored_device_id: object,
    router_device_id: Any,
    should_create_issue: bool,
    setup_succeeds: bool,
) -> None:
    """async_setup_entry should handle malformed and mismatched device IDs safely.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        stored_device_id (object): Device identifier already stored in the registry.
        router_device_id (Any): Identifier of the router device in the registry.
        should_create_issue (bool): Whether the scenario should create a repair issue.
        setup_succeeds (bool): Whether the simulated platform setup succeeds.
    """
    create_client = MagicMock(side_effect=fake_client(device_id=router_device_id))
    patch_opnsense_client(monkeypatch, init_mod, create_client)
    # use shared coordinator capture fixture
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    # use the shared helper to construct the entry for consistency
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: stored_device_id,
        },
        options={},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()

    issue_kwargs: dict[str, Any] = {}

    def _capture_issue(**kwargs: Any) -> None:
        """Capture the startup Device ID repair issue payload.

        Args:
            kwargs (Any): Additional keyword arguments accepted by the test double.
        """
        issue_kwargs.update(kwargs)

    monkeypatch.setattr(ir, "async_create_issue", _capture_issue)

    if init_mod.is_valid_device_id(stored_device_id) and not init_mod.is_valid_device_id(
        router_device_id
    ):
        with pytest.raises(ConfigEntryNotReady, match="usable Hardware ID"):
            await init_mod.async_setup_entry(hass, entry)
        assert not issue_kwargs
        assert hass.config_entries.async_forward_entry_setups.await_count == 0
        assert all(inst.shut for inst in coordinator_capture.instances)
        return

    res = await init_mod.async_setup_entry(hass, entry)
    if should_create_issue:
        # should return False because router id mismatches and coordinator.shutdown called
        assert res is False
        assert any(getattr(inst, "shut", False) for inst in coordinator_capture.instances)
        assert hass.config_entries.async_forward_entry_setups.await_count == 0
        assert issue_kwargs["is_fixable"] is True
        assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
        assert issue_kwargs["data"] == {
            "entry_id": entry.entry_id,
            "old_device_id": "dev1",
            "new_device_id": router_device_id,
        }
        assert issue_kwargs["translation_placeholders"] == {
            "entry_title": entry.title,
            "old_device_id": "dev1",
            "new_device_id": router_device_id,
        }
    elif setup_succeeds:
        assert res is True
        assert not issue_kwargs
        assert hass.config_entries.async_forward_entry_setups.await_count == 1
        assert not any(getattr(inst, "shut", False) for inst in coordinator_capture.instances)
    else:
        assert res is False
        assert not issue_kwargs
        create_client.assert_not_called()
        assert coordinator_capture.instances == []
        assert hass.config_entries.async_forward_entry_setups.await_count == 0


@pytest.mark.asyncio
async def test_async_update_listener_not_reload(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """_async_update_listener should set SHOULD_RELOAD True and not call reload when flag False.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(entry_id="e", unique_id="u")
    # ensure runtime_data exists and set SHOULD_RELOAD to False
    setattr(entry.runtime_data, SHOULD_RELOAD, False)

    # hass with config_entries.async_reload not called
    hass = MagicMock(spec=HomeAssistant)
    hass.config_entries = MagicMock()
    hass.config_entries.async_reload = AsyncMock()

    # should set SHOULD_RELOAD back to True and not call reload
    await init_mod._async_update_listener(hass, entry)
    assert getattr(entry.runtime_data, SHOULD_RELOAD) is True
    hass.config_entries.async_reload.assert_not_called()


@pytest.mark.asyncio
async def test_async_remove_config_entry_device_branches(
    monkeypatch: pytest.MonkeyPatch, hass: HomeAssistant
) -> None:
    """Verify removal logic for config entry device registry branches.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        hass (HomeAssistant): Home Assistant test instance used by the helper.
    """
    device = MagicMock()
    device.via_device_id = True
    device.id = "d1"
    res = await init_mod.async_remove_config_entry_device(hass, MagicMock(spec=ConfigEntry), device)
    assert res is False

    # device_entry with linked entity -> False
    device = MagicMock()
    device.via_device_id = False
    device.id = "d2"

    # fake registry that returns one entity with matching device_id
    ent = MagicMock()
    ent.device_id = "d2"
    monkeypatch.setattr(er, "async_get", lambda hass: object())
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [ent]
    )
    res = await init_mod.async_remove_config_entry_device(hass, MagicMock(entry_id="x"), device)
    assert res is False


@pytest.mark.asyncio
async def test_async_remove_config_entry_device_no_linked_entities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When no linked entities exist for a device, removal should succeed (return True).

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    # device not linked via via_device_id and has an id
    device = MagicMock()
    device.via_device_id = False
    device.id = "d3"

    # fake entity registry returns no entities for the config entry
    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    # call the removal helper with a dummy config entry
    res = await init_mod.async_remove_config_entry_device(
        MagicMock(spec=HomeAssistant), MagicMock(entry_id="x"), device
    )
    assert res is True


@pytest.mark.asyncio
async def test_async_unload_entry_and_pop(
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """async_unload_entry removes the entry, closes the client, and keeps credentials out of the log.

    Args:
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        caplog (pytest.LogCaptureFixture): pytest fixture capturing log output.
    """
    entry = make_config_entry(
        data={CONF_USERNAME: "test-key", CONF_PASSWORD: "test-secret"}, entry_id="e_unload"
    )
    # use the constant names used by the integration
    setattr(entry.runtime_data, LOADED_PLATFORMS, ["p1"])
    unload_order: list[str] = []

    def _record_client_close() -> None:
        """Record client shutdown order."""
        unload_order.append("client_close")

    def _record_live_shutdown() -> None:
        """Record live traffic shutdown order."""
        unload_order.append("live_shutdown")

    def _record_platform_unload(_entry: Any, _platforms: Any) -> bool:
        """Record platform unload order and return success.

        Returns:
            bool: Success or match result produced by the simulated operation.

        Args:
            _entry (Any): Config entry passed to the listener callback.
            _platforms (Any): Platforms forwarded by the setup test double.
        """
        unload_order.append("platforms_unloaded")
        return True

    fake_client = MagicMock()
    fake_client.async_close = AsyncMock(side_effect=_record_client_close)
    fake_live_traffic = MagicMock()
    fake_live_traffic.async_shutdown = AsyncMock(side_effect=_record_live_shutdown)
    setattr(entry.runtime_data, OPNSENSE_CLIENT, fake_client)
    entry.runtime_data.live_traffic_coordinator = fake_live_traffic

    hass = ph_hass
    hass.config_entries.async_unload_platforms = AsyncMock(side_effect=_record_platform_unload)
    hass.data = {DOMAIN: {entry.entry_id: fake_client}}
    caplog.set_level("DEBUG")
    res = await init_mod.async_unload_entry(hass, entry)
    assert res is True
    assert entry.entry_id not in hass.data[DOMAIN]
    assert unload_order == ["platforms_unloaded", "live_shutdown", "client_close"]
    fake_client.async_close.assert_awaited_once()
    fake_live_traffic.async_shutdown.assert_awaited_once()
    assert "test-key" not in caplog.text
    assert "test-secret" not in caplog.text


@pytest.mark.asyncio
async def test_async_handle_hass_stop_shuts_down_background_work(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """_async_handle_hass_stop should stop every coordinator and close the client.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry()
    stop_order: list[str] = []
    entry.runtime_data.live_traffic_coordinator.async_shutdown = AsyncMock(
        side_effect=lambda: stop_order.append("live_traffic")
    )
    setattr(
        entry.runtime_data,
        COORDINATOR,
        MagicMock(async_shutdown=AsyncMock(side_effect=lambda: stop_order.append("coordinator"))),
    )
    setattr(
        entry.runtime_data,
        DEVICE_TRACKER_COORDINATOR,
        MagicMock(
            async_shutdown=AsyncMock(side_effect=lambda: stop_order.append("device_tracker"))
        ),
    )
    entry.runtime_data.query_stats_coordinator = MagicMock(
        async_shutdown=AsyncMock(side_effect=lambda: stop_order.append("query_stats"))
    )
    setattr(
        entry.runtime_data,
        OPNSENSE_CLIENT,
        MagicMock(async_close=AsyncMock(side_effect=lambda: stop_order.append("client"))),
    )

    await init_mod._async_handle_hass_stop(entry, MagicMock())

    assert stop_order == ["live_traffic", "coordinator", "device_tracker", "query_stats", "client"]


@pytest.mark.asyncio
async def test_async_handle_hass_stop_skips_absent_coordinators(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """_async_handle_hass_stop should tolerate a CARP-style entry with no trackers.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        runtime_data=init_mod.OPNsenseData(
            coordinator=MagicMock(async_shutdown=AsyncMock()),
            device_tracker_coordinator=None,
            opnsense_client=MagicMock(async_close=AsyncMock()),
            loaded_platforms=[],
            device_unique_id=None,
        )
    )

    await init_mod._async_handle_hass_stop(entry, MagicMock())

    entry.runtime_data.coordinator.async_shutdown.assert_awaited_once()
    entry.runtime_data.opnsense_client.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_migrate_1_to_2_updates_entry(ph_hass: Any) -> None:
    """_migrate_1_to_2 migrates tls_insecure to verify_ssl and updates version.

    Args:
        ph_hass (Any): Patched Home Assistant test instance.
    """
    cfg = MagicMock()
    cfg.data = {CONF_TLS_INSECURE: True}
    # ensure verify_ssl missing
    cfg.version = 1
    # mock async_update_entry
    hass = ph_hass
    hass.config_entries.async_update_entry = MagicMock(return_value=True)
    res = await _migrate_1_to_2(hass, cfg)
    assert res is True
    # verify async_update_entry was called with the migrated data: tls_insecure removed
    # and verify_ssl derived as not tls_insecure, and version set to 2
    expected_data = {CONF_VERIFY_SSL: False}
    hass.config_entries.async_update_entry.assert_called_once_with(
        cfg, data=expected_data, version=2
    )

    # Also test tls_insecure == False -> verify_ssl True
    cfg2 = MagicMock()
    cfg2.data = {CONF_TLS_INSECURE: False}
    cfg2.version = 1
    # reset mock
    hass.config_entries.async_update_entry = MagicMock(return_value=True)
    res2 = await _migrate_1_to_2(hass, cfg2)
    assert res2 is True
    expected_data2 = {CONF_VERIFY_SSL: True}
    hass.config_entries.async_update_entry.assert_called_once_with(
        cfg2, data=expected_data2, version=2
    )


@pytest.mark.asyncio
async def test_async_migrate_entry_rejects_future_version(ph_hass: Any) -> None:
    """async_migrate_entry returns False for versions greater than supported.

    Args:
        ph_hass (Any): Patched Home Assistant test instance.
    """
    cfg = MagicMock()
    cfg.version = 7
    # should return False
    res = await init_mod.async_migrate_entry(ph_hass, cfg)
    assert res is False


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [0])
async def test_async_migrate_entry_does_not_call_migrate_3_to_4_when_version_not_3(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, version: Any
) -> None:
    """When entry.version is not 3, _migrate_3_to_4 must not be called.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        version (Any): Migration or firmware version exercised by the scenario.
    """
    mock_m3 = AsyncMock(return_value=True)
    monkeypatch.setattr(init_mod, "_migrate_3_to_4", mock_m3)

    cfg = MagicMock()
    cfg.version = version

    res = await init_mod.async_migrate_entry(ph_hass, cfg)

    # for versions not 3, migration should complete (except versions >6, which are handled earlier)
    assert res is True
    mock_m3.assert_not_called()


@pytest.mark.asyncio
async def test_async_migrate_entry_uses_throw_errors_for_migration_client(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any
) -> None:
    """Migration should create the OPNsense client with throw_errors enabled.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=3,
    )
    entry.add_to_hass(ph_hass)

    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={})
    client.get_telemetry = AsyncMock(return_value={"filesystems": []})
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)
    monkeypatch.setattr(er, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is True
    create_client.assert_called_once_with(
        hass=ph_hass,
        config_entry=entry,
        throw_errors=True,
    )


@pytest.mark.asyncio
async def test_migrate_4_to_5_removes_rule_switch_entities(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any
) -> None:
    """_migrate_4_to_5 removes stale rule switch entities and updates config entry version.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    slugified_prefix: str = slugify("router unit")
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "router unit",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        unique_id="router unit",
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {"row-key": {"uuid": "current"}}})
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    legacy_filter = _RegistryEntity("switch.filter", f"{slugified_prefix}_filter_123")
    legacy_nat_pf = _RegistryEntity("switch.nat_pf", f"{slugified_prefix}_nat_port_forward_123")
    legacy_nat_out = _RegistryEntity("switch.nat_out", f"{slugified_prefix}_nat_outbound_123")
    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale", f"{slugified_prefix}_firewall_rule_stale"
    )
    current_native_firewall = _RegistryEntity(
        "switch.firewall_rule_current", f"{slugified_prefix}_firewall_rule_current"
    )
    native_nat = _RegistryEntity("switch.firewall_nat", f"{slugified_prefix}_firewall_nat_123")
    unrelated_entry = _RegistryEntity("switch.unrelated_filter", "unrelated_filter_123")
    service_entity = _RegistryEntity("switch.service", f"{slugified_prefix}_service_unbound_status")
    telemetry_entity = _RegistryEntity("sensor.telemetry", f"{slugified_prefix}_telemetry_cpu")

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            legacy_filter,
            legacy_nat_pf,
            legacy_nat_out,
            stale_native_firewall,
            current_native_firewall,
            native_nat,
            unrelated_entry,
            service_entity,
            telemetry_entity,
        ],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is True
    entity_registry.async_remove.assert_has_calls(
        [
            call(legacy_filter.entity_id),
            call(legacy_nat_pf.entity_id),
            call(legacy_nat_out.entity_id),
            call(stale_native_firewall.entity_id),
        ],
        any_order=True,
    )
    assert entity_registry.async_remove.call_count == 4
    assert all(
        remove_call.args[0] != unrelated_entry.entity_id
        for remove_call in entity_registry.async_remove.call_args_list
    )
    assert ph_hass.config_entries.async_update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
async def test_migrate_4_to_5_uses_rule_key_when_uuid_is_missing(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any
) -> None:
    """_migrate_4_to_5 should keep non-uuid rules by mapping key.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "deviceid",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {"r1": {"description": "current"}}})
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    legacy_filter = _RegistryEntity("switch.filter", "deviceid_filter_123")
    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale", "deviceid_firewall_rule_stale"
    )
    current_native_firewall = _RegistryEntity(
        "switch.firewall_rule_current", "deviceid_firewall_rule_r1"
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            legacy_filter,
            stale_native_firewall,
            current_native_firewall,
        ],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    assert entity_registry.async_remove.call_count == 2
    entity_registry.async_remove.assert_has_calls(
        [call(legacy_filter.entity_id), call(stale_native_firewall.entity_id)],
        any_order=True,
    )
    removed_entity_ids = {
        remove_call.args[0] for remove_call in entity_registry.async_remove.call_args_list
    }
    assert current_native_firewall.entity_id not in removed_entity_ids
    assert ph_hass.config_entries.async_update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
async def test_migrate_4_to_5_sync_disabled_skips_firewall_fetch_removes_native_firewall_and_nat_rules(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
) -> None:
    """_migrate_4_to_5 should remove native firewall and NAT rules when sync is disabled.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    data: dict[str, Any] = {
        CONF_DEVICE_UNIQUE_ID: "deviceid",
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    data[CONF_SYNC_FIREWALL_AND_NAT] = False
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=data,
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {}})
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    legacy_filter = _RegistryEntity("switch.filter", "deviceid_filter_123")
    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale", "deviceid_firewall_rule_stale"
    )
    current_native_firewall = _RegistryEntity(
        "switch.firewall_rule_current", "deviceid_firewall_rule_current"
    )
    native_nat = _RegistryEntity("switch.firewall_nat", "deviceid_firewall_nat_123")

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            legacy_filter,
            stale_native_firewall,
            current_native_firewall,
            native_nat,
        ],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    client.get_firewall.assert_not_called()
    entity_registry.async_remove.assert_has_calls(
        [
            call(legacy_filter.entity_id),
            call(stale_native_firewall.entity_id),
            call(current_native_firewall.entity_id),
            call(native_nat.entity_id),
        ],
        any_order=True,
    )
    assert entity_registry.async_remove.call_count == 4
    removed_entity_ids = {
        remove_call.args[0] for remove_call in entity_registry.async_remove.call_args_list
    }
    assert stale_native_firewall.entity_id in removed_entity_ids
    assert current_native_firewall.entity_id in removed_entity_ids
    assert native_nat.entity_id in removed_entity_ids
    assert ph_hass.config_entries.async_update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]
    create_client.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_4_to_5_granular_entry_defaults_missing_category_key_to_enabled(
    monkeypatch: pytest.MonkeyPatch, ph_hass: HomeAssistant
) -> None:
    """Granular migration preserves firewall sync for entries missing the category key.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "deviceid",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_GRANULAR_SYNC_OPTIONS: True,
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    assert CONF_SYNC_FIREWALL_AND_NAT not in entry.data

    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {"row-key": {"uuid": "current"}}})
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale",
        "deviceid_firewall_rule_stale",
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [stale_native_firewall],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    create_client.assert_called_once()
    client.get_firewall.assert_awaited_once()
    entity_registry.async_remove.assert_called_once_with(stale_native_firewall.entity_id)
    assert update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
async def test_migrate_4_to_5_non_granular_entry_missing_category_key_preserves_sync(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
) -> None:
    """A non-granular entry without a category key should preserve current rule entities.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "deviceid",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_GRANULAR_SYNC_OPTIONS: False,
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(
        return_value={
            "rules": {"keep": {"uuid": "current"}},
            "nat": {
                "source_nat": {"source-keep": {"uuid": "current"}},
            },
        }
    )
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    legacy_filter = _RegistryEntity("switch.filter", "deviceid_filter_123")
    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale", "deviceid_firewall_rule_stale"
    )
    stale_nat = _RegistryEntity(
        "switch.firewall_nat",
        slugify("deviceid.firewall.nat.source_nat.removed_source"),
    )
    current_native_firewall = _RegistryEntity(
        "switch.firewall_rule_current", "deviceid_firewall_rule_current"
    )
    current_nat = _RegistryEntity(
        "switch.firewall_nat_current",
        slugify("deviceid.firewall.nat.source_nat.current"),
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            legacy_filter,
            stale_native_firewall,
            stale_nat,
            current_native_firewall,
            current_nat,
        ],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    create_client.assert_called_once()
    client.get_firewall.assert_awaited_once()
    removed_entity_ids = {
        remove_call.args[0] for remove_call in entity_registry.async_remove.call_args_list
    }
    assert legacy_filter.entity_id in removed_entity_ids
    assert stale_native_firewall.entity_id in removed_entity_ids
    assert stale_nat.entity_id in removed_entity_ids
    assert current_native_firewall.entity_id not in removed_entity_ids
    assert current_nat.entity_id not in removed_entity_ids
    assert entity_registry.async_remove.call_count == 3
    assert update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        pytest.param({}, True, id="legacy-default"),
        pytest.param({CONF_GRANULAR_SYNC_OPTIONS: False}, True, id="non-granular-default"),
        pytest.param(
            {
                CONF_GRANULAR_SYNC_OPTIONS: False,
                CONF_SYNC_FIREWALL_AND_NAT: True,
            },
            True,
            id="explicit-category-enabled",
        ),
        pytest.param(
            {
                CONF_GRANULAR_SYNC_OPTIONS: True,
                CONF_SYNC_FIREWALL_AND_NAT: False,
            },
            False,
            id="explicit-category-disabled",
        ),
    ],
)
def test_is_firewall_sync_enabled_uses_category_then_default(
    data: dict[str, Any], expected: bool
) -> None:
    """Migration sync state should preserve explicit and runtime defaults.

    Args:
        data (dict[str, Any]): Synthetic integration data used by the scenario.
        expected (bool): Outcome asserted by the parameterized scenario.
    """
    entry = MagicMock()
    entry.data = data

    assert _is_firewall_sync_enabled(entry) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sync_firewall_and_nat", "device_unique_id"),
    [
        pytest.param(True, None, id="enabled-missing"),
        pytest.param(False, None, id="disabled-missing"),
        pytest.param(True, "", id="enabled-empty"),
        pytest.param(False, "", id="disabled-empty"),
        pytest.param(True, "   ", id="enabled-whitespace"),
        pytest.param(False, "   ", id="disabled-whitespace"),
    ],
)
async def test_migrate_4_to_5_defers_when_device_unique_id_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    sync_firewall_and_nat: bool,
    device_unique_id: str | None,
) -> None:
    """_migrate_4_to_5 should defer when migration lacks a device unique ID.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        sync_firewall_and_nat (bool): Whether firewall and NAT synchronization is enabled.
        device_unique_id (str | None): Unique identifier assigned to the test device.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry_data: dict[str, Any] = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    if not sync_firewall_and_nat:
        entry_data[CONF_SYNC_FIREWALL_AND_NAT] = False
    if device_unique_id is not None:
        entry_data[CONF_DEVICE_UNIQUE_ID] = device_unique_id
    entry_prefix = slugify("device-id")
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=entry_data,
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {"r1": {"uuid": "keep"}}})
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    legacy_filter = _RegistryEntity("switch.filter", f"{entry_prefix}_filter_123")
    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [legacy_filter],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is False
    entity_registry.async_remove.assert_not_called()
    update_entry.assert_not_called()
    if sync_firewall_and_nat:
        create_client.assert_called_once_with(
            hass=ph_hass,
            config_entry=entry,
            throw_errors=True,
        )
    else:
        create_client.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_4_to_5_defers_when_migration_client_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
) -> None:
    """_migrate_4_to_5 should defer enabled sync without a migration client.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_SYNC_FIREWALL_AND_NAT: True,
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)

    result = await _migrate_4_to_5(ph_hass, entry, migration_client=None)

    assert result is False
    update_entry.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "firewall_result",
    [
        pytest.param(OPNsenseError("unavailable"), id="fetch-error"),
    ],
)
async def test_migrate_4_to_5_defers_when_firewall_rules_unavailable(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, firewall_result: Any
) -> None:
    """_migrate_4_to_5 should not version-bump when firewall rules cannot be fetched.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        firewall_result (Any): Simulated firewall-rule query result.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    if isinstance(firewall_result, OPNsenseError):
        client.get_firewall = AsyncMock(side_effect=firewall_result)
    else:
        client.get_firewall = AsyncMock(return_value=firewall_result)
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    entry_prefix = slugify("device-id")
    legacy_filter = _RegistryEntity("switch.filter", f"{entry_prefix}_filter_123")

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [legacy_filter],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is False
    entity_registry.async_remove.assert_not_called()
    ph_hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_4_to_5_completes_when_firewall_privileges_are_missing(
    monkeypatch: pytest.MonkeyPatch, ph_hass: HomeAssistant
) -> None:
    """Migration should not block unrelated entities on missing firewall privileges.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(side_effect=OPNsensePrivilegeMissing("forbidden"))
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    entry_prefix = slugify("device-id")
    legacy_filter = _RegistryEntity("switch.filter", f"{entry_prefix}_filter_123")
    native_firewall = _RegistryEntity(
        "switch.firewall_rule", f"{entry_prefix}_firewall_rule_current"
    )
    native_nat = _RegistryEntity(
        "switch.firewall_nat", f"{entry_prefix}_firewall_nat_source_nat_current"
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [legacy_filter, native_firewall, native_nat],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    entity_registry.async_remove.assert_called_once_with(legacy_filter.entity_id)
    assert update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "firewall_payload",
    [
        pytest.param({}, id="missing-rules"),
        pytest.param({"rules": []}, id="invalid-rules"),
        pytest.param([], id="invalid-firewall-payload"),
    ],
)
async def test_migrate_4_to_5_skips_native_pruning_when_rules_payload_unavailable(
    monkeypatch: pytest.MonkeyPatch, ph_hass: HomeAssistant, firewall_payload: object
) -> None:
    """_migrate_4_to_5 should complete migration with legacy cleanup only when rules are unavailable.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        firewall_payload (object): Synthetic firewall-rule API payload.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value=firewall_payload)
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    entry_prefix = slugify("device-id")
    legacy_filter = _RegistryEntity("switch.filter", f"{entry_prefix}_filter_123")
    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule", f"{entry_prefix}_firewall_rule_stale"
    )
    stale_native_nat = _RegistryEntity(
        "switch.firewall_nat", slugify("deviceid.firewall.nat.source_nat.stale_source")
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [legacy_filter, stale_native_firewall, stale_native_nat],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)

    assert res is True
    entity_registry.async_remove.assert_has_calls(
        [call(legacy_filter.entity_id)],
        any_order=True,
    )
    assert entity_registry.async_remove.call_count == 1
    assert update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [KeyError("legacy"), ValueError("legacy")])
async def test_migrate_4_to_5_legacy_entity_remove_failure_aborts_migration(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, exc: BaseException
) -> None:
    """_migrate_4_to_5 returns False when entity removal raises handled exceptions.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        exc (BaseException): Exception supplied to the simulated context exit.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {}})
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    entry_prefix = slugify("device-id")
    broken_ent = _RegistryEntity("switch.filter", f"{entry_prefix}_filter_123")
    ok_ent = _RegistryEntity("switch.nat_pf", f"{entry_prefix}_nat_port_forward_123")

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock(side_effect=[exc, None])
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [broken_ent, ok_ent],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is False
    assert entity_registry.async_remove.call_count == 1
    entity_registry.async_remove.assert_has_calls([call(broken_ent.entity_id)])
    ph_hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_4_to_5_preserves_native_nat_switches_for_unknown_inventory(
    monkeypatch: pytest.MonkeyPatch, ph_hass: HomeAssistant
) -> None:
    """Retain switches of unknown rule groups and prune those of readable empty groups.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to supply the client response.
        ph_hass (HomeAssistant): Home Assistant instance with a real entity registry.
    """
    entry = MockConfigEntry(domain=DOMAIN, data={CONF_DEVICE_UNIQUE_ID: "deviceid"}, version=4)
    entry.add_to_hass(ph_hass)
    client = MagicMock(spec=OPNsenseClient)
    client.get_firewall = AsyncMock(
        return_value={
            "rules": None,
            "nat": {"d_nat": {}, "one_to_one": {}, "source_nat": {}, "npt": None},
        }
    )
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )
    registry = er.async_get(ph_hass)
    firewall_rule = registry.async_get_or_create(
        "switch", DOMAIN, "deviceid_firewall_rule_keep", config_entry=entry
    )
    npt = registry.async_get_or_create(
        "switch", DOMAIN, "deviceid_firewall_nat_npt_keep", config_entry=entry
    )
    destination = registry.async_get_or_create(
        "switch", DOMAIN, "deviceid_firewall_nat_d_nat_stale", config_entry=entry
    )

    assert await init_mod.async_migrate_entry(ph_hass, entry)

    assert registry.async_get(firewall_rule.entity_id) is not None
    assert registry.async_get(npt.entity_id) is not None
    assert registry.async_get(destination.entity_id) is None


@pytest.mark.asyncio
async def test_migrate_4_to_5_sync_enabled_prunes_stale_native_nat_rule_entities(
    monkeypatch: pytest.MonkeyPatch, ph_hass: HomeAssistant
) -> None:
    """_migrate_4_to_5 should prune stale native NAT IDs for explicit empty NAT sections.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
    """
    update_entry = MagicMock(return_value=True)
    monkeypatch.setattr(ph_hass.config_entries, "async_update_entry", update_entry)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "deviceid",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(
        return_value={
            "rules": {"r1": {"uuid": "keep"}},
            "nat": {
                "source_nat": {
                    "source-current": {"uuid": "current_source"},
                    "source-kept": {"uuid": "kept_source"},
                },
                "d_nat": {
                    "dnat-current": {"uuid": "current_dnat"},
                    "dnat-kept": {"uuid": "kept_dnat"},
                },
                "npt": {"npt-current": {"uuid": "current_npt"}},
                "one_to_one": {},
            },
        }
    )
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    stale_native_firewall = _RegistryEntity(
        "switch.firewall_rule_stale", "deviceid_firewall_rule_stale"
    )
    current_native_firewall = _RegistryEntity(
        "switch.firewall_rule_keep", "deviceid_firewall_rule_keep"
    )
    stale_nat_source = _RegistryEntity(
        "switch.firewall_nat_source",
        slugify("deviceid.firewall.nat.source_nat.removed_source"),
    )
    current_nat_source = _RegistryEntity(
        "switch.firewall_nat_source_current",
        slugify("deviceid.firewall.nat.source_nat.current_source"),
    )
    stale_nat_dnat = _RegistryEntity(
        "switch.firewall_nat_dnat",
        slugify("deviceid.firewall.nat.d_nat.removed_dnat"),
    )
    current_nat_dnat = _RegistryEntity(
        "switch.firewall_nat_dnat_current",
        slugify("deviceid.firewall.nat.d_nat.current_dnat"),
    )
    stale_nat_npt = _RegistryEntity(
        "switch.firewall_nat_npt",
        slugify("deviceid.firewall.nat.npt.stale_npt"),
    )
    stale_nat_one_to_one = _RegistryEntity(
        "switch.firewall_nat_one_to_one",
        slugify("deviceid.firewall.nat.one_to_one.stale_one_to_one"),
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            stale_native_firewall,
            current_native_firewall,
            stale_nat_source,
            current_nat_source,
            stale_nat_dnat,
            current_nat_dnat,
            stale_nat_npt,
            stale_nat_one_to_one,
        ],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is True
    entity_registry.async_remove.assert_has_calls(
        [
            call(stale_native_firewall.entity_id),
            call(stale_nat_source.entity_id),
            call(stale_nat_dnat.entity_id),
            call(stale_nat_npt.entity_id),
            call(stale_nat_one_to_one.entity_id),
        ],
        any_order=True,
    )
    removed_entity_ids = {
        remove_call.args[0] for remove_call in entity_registry.async_remove.call_args_list
    }
    assert current_native_firewall.entity_id not in removed_entity_ids
    assert current_nat_source.entity_id not in removed_entity_ids
    assert current_nat_dnat.entity_id not in removed_entity_ids
    assert stale_nat_one_to_one.entity_id in removed_entity_ids
    assert entity_registry.async_remove.call_count == 5
    assert update_entry.call_args_list == [
        call(entry, version=5),
        call(entry, version=6),
    ]


@pytest.mark.asyncio
async def test_migrate_4_to_5_version_bump_failure_aborts_migration(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any
) -> None:
    """_migrate_4_to_5 returns False when async_update_entry fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=False)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "device-id",
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        version=4,
    )
    entry.add_to_hass(ph_hass)
    client = MagicMock()
    client.get_firewall = AsyncMock(return_value={"rules": {}})
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", MagicMock(return_value=client)
    )

    legacy_filter = _RegistryEntity("switch.filter", f"{slugify('device-id')}_filter_123")

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [legacy_filter],
    )

    res = await init_mod.async_migrate_entry(ph_hass, entry)
    assert res is False
    ph_hass.config_entries.async_update_entry.assert_called_once_with(entry, version=5)


@pytest.mark.asyncio
@pytest.mark.parametrize("should_raise", [False, True])
async def test_async_setup_calls_services_and_handles_exceptions(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, should_raise: Any
) -> None:
    """Verify ``async_setup`` invokes the service hook and propagates errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): Pytest monkeypatch fixture.
        ph_hass (Any): Home Assistant test instance.
        should_raise (Any): Whether the service hook should raise an error.
    """
    mock_align = MagicMock()
    if should_raise:
        mock_services = AsyncMock(side_effect=RuntimeError("fail"))
    else:
        mock_services = AsyncMock(return_value=None)

    monkeypatch.setattr(init_mod, "_align_aiopnsense_log_level", mock_align)
    monkeypatch.setattr(init_mod, "async_setup_services", mock_services)

    if should_raise:
        with pytest.raises(RuntimeError):
            await init_mod.async_setup(ph_hass, {})
        mock_services.assert_awaited_once()
        mock_align.assert_called_once_with()
    else:
        res = await init_mod.async_setup(ph_hass, {})
        assert res is True
        mock_services.assert_awaited_once()
        mock_align.assert_called_once_with()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("entry_id", "entry_data", "entry_unique_id", "entity_unique_id_prefix"),
    [
        (
            "device-entry",
            {CONF_DEVICE_UNIQUE_ID: "dev1", "sync_telemetry": False},
            "stale-device-id",
            "dev1",
        ),
        (
            "carp-entry",
            {CONF_ENTRY_TYPE: ENTRY_TYPE_CARP, "sync_telemetry": False},
            None,
            "carp_entry",
        ),
    ],
)
async def test_async_update_listener_reload_and_remove(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    entry_id: str,
    entry_data: dict[str, Any],
    entry_unique_id: str | None,
    entity_unique_id_prefix: str,
) -> None:
    """Remove disabled entities using the same identity prefix as entity creation.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        entry_id (str): Configuration entry identifier under test.
        entry_data (dict[str, Any]): Configuration data used to create the client.
        entry_unique_id (str | None): Unique identifier assigned to the configuration entry.
        entity_unique_id_prefix (str): Prefix expected on migrated entity unique IDs.
    """
    # Prepare entry with SHOULD_RELOAD True and granular sync option disabled to force removal_prefixes
    entry = make_config_entry(
        entry_id=entry_id,
        data=entry_data,
        unique_id=entry_unique_id,
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)
    # config entries and hass async reload stub
    # use migration fixture which provides config_entries and async helpers
    hass = ph_hass
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    # construct an entity that should be removed by unique_id prefix
    class Ent:
        """Minimal entity registry entry used by listener cleanup tests."""

        def __init__(self, entity_id: Any, unique_id: Any) -> None:
            """Store the entity and unique IDs used by the update-listener test.

            Args:
                entity_id (Any): Registry entity identifier under test.
                unique_id (Any): Registry unique identifier under test.
            """
            self.entity_id = entity_id
            self.unique_id = unique_id
            self.domain = Platform.SENSOR

    # explicitly use the 'sync_telemetry' prefix so the test targets the intended sync item
    prefix = list(GRANULAR_SYNC_PREFIX["sync_telemetry"])
    pre = prefix[0]
    ent = Ent("sensor.x", f"{entity_unique_id_prefix}_{pre}_suffix")

    # monkeypatch entity registry functions
    er_reg = MagicMock()
    er_reg.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [ent]
    )
    # patch device registry to return no devices and provide async_remove_device
    dr_reg = MagicMock()
    dr_reg.async_remove_device = MagicMock()
    monkeypatch.setattr(dr, "async_get", lambda hass: dr_reg)
    monkeypatch.setattr(dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    # config option already provided via factory; no mutation needed

    await init_mod._async_update_listener(hass, entry)

    # async_create_task should have been used to schedule reload
    assert hass.async_create_task.called

    # entity matched by prefix should be removed; no devices to remove
    er_reg.async_remove.assert_called_once_with(ent.entity_id)
    dr_reg.async_remove_device.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(("sync_enabled", "expect_removed"), [(False, True), (True, False)])
async def test_async_update_listener_handles_native_firewall_entities_by_sync_state(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    sync_enabled: bool,
    expect_removed: bool,
) -> None:
    """Remove native firewall entities only when Firewall/NAT sync is disabled.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        sync_enabled (bool): Whether the relevant synchronization option is enabled.
        expect_removed (bool): Whether the legacy registry entry should be removed.
    """
    entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: sync_enabled,
        },
        unique_id="unit two",
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    hass = ph_hass
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    class Ent:
        """Simple entity record for registry cleanup assertions."""

        def __init__(self, entity_id: str, unique_id: str) -> None:
            """Store entity and unique IDs for the test.

            Args:
                entity_id (str): Registry entity identifier under test.
                unique_id (str): Registry unique identifier under test.
            """
            self.entity_id = entity_id
            self.unique_id = unique_id

    ent = Ent(
        "switch.native_firewall",
        f"{slugify(entry.data[CONF_DEVICE_UNIQUE_ID])}_firewall_rule_rule1",
    )

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [ent],
    )

    device_registry = MagicMock()
    device_registry.async_remove_device = MagicMock()
    monkeypatch.setattr(dr, "async_get", lambda hass: device_registry)
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [],
    )

    await init_mod._async_update_listener(hass, entry)

    if expect_removed:
        entity_registry.async_remove.assert_called_once_with(ent.entity_id)
    else:
        entity_registry.async_remove.assert_not_called()


@pytest.mark.asyncio
async def test_async_update_listener_uses_shared_default_for_smart_entity_pruning(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Missing SMART sync config should preserve registered SMART entities.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1"},
        unique_id="u123",
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)
    hass = ph_hass
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    smart_entity = MagicMock()
    smart_entity.entity_id = "binary_sensor.opnsense_smart_nvme0_status"
    smart_entity.unique_id = f"{entry.data[CONF_DEVICE_UNIQUE_ID]}_smart_nvme0_status"
    telemetry_entity = MagicMock()
    telemetry_entity.entity_id = "sensor.opnsense_cpu"
    telemetry_entity.unique_id = f"{entry.data[CONF_DEVICE_UNIQUE_ID]}_telemetry_cpu"

    entity_registry = MagicMock()
    entity_registry.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [smart_entity, telemetry_entity],
    )

    device_registry = MagicMock()
    device_registry.async_remove_device = MagicMock()
    monkeypatch.setattr(dr, "async_get", lambda hass: device_registry)
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [],
    )

    await init_mod._async_update_listener(hass, entry)

    entity_registry.async_remove.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("dt_enabled", "via_device_id", "tracker_device_id", "expect_updated"),
    [
        (False, True, "tracked-device", True),
        (False, False, "tracked-device", True),
        (True, True, "tracked-device", False),
        (False, True, None, False),
    ],
)
async def test_async_update_listener_device_removal_param(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    dt_enabled: Any,
    via_device_id: Any,
    tracker_device_id: Any,
    expect_updated: Any,
) -> None:
    """Remove only this config entry from tracked devices when tracking is disabled.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        dt_enabled (Any): Whether device tracking is enabled for the scenario.
        via_device_id (Any): Existing parent-device reference in the registry.
        tracker_device_id (Any): Identifier of the device-tracker registry device.
        expect_updated (Any): Whether the registry device should be updated.
    """
    # create an entry with the device tracker option set per parameter
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1"},
        options={CONF_DEVICE_TRACKER_ENABLED: dt_enabled},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    hass = ph_hass
    hass.config_entries.async_reload = AsyncMock()
    hass.data = {}

    # ensure hass.async_create_task exists for scheduling reload
    if not hasattr(hass, "async_create_task"):
        hass.async_create_task = MagicMock()

    dt_ent = None
    if tracker_device_id is not None:
        dt_ent = MagicMock(
            entity_id=f"device_tracker.{tracker_device_id}",
            domain=Platform.DEVICE_TRACKER,
            unique_id=f"{entry.unique_id}_{tracker_device_id}",
            device_id=tracker_device_id,
        )

    # prepare a single device entry returned by the device registry
    device = MagicMock()
    device.via_device_id = via_device_id
    device.id = tracker_device_id or "d_device"
    device.name = "devname"

    dr_reg = MagicMock()
    dr_reg.async_remove_device = MagicMock()
    dr_reg.async_update_device = MagicMock()
    monkeypatch.setattr(dr, "async_get", lambda hass: dr_reg)
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [device],
    )

    # ensure no entity registry removals interfere
    er_reg = MagicMock()
    er_reg.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [dt_ent] if dt_ent is not None else [],
    )

    await init_mod._async_update_listener(hass, entry)

    dr_reg.async_remove_device.assert_not_called()
    if tracker_device_id is None:
        er_reg.async_remove.assert_not_called()
    if expect_updated:
        dr_reg.async_update_device.assert_called_once_with(
            device.id, remove_config_entry_id=entry.entry_id
        )
    else:
        dr_reg.async_update_device.assert_not_called()


@pytest.mark.asyncio
async def test_async_update_listener_detaches_no_parent_tracker_device(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Trackers with no parent remain detached from removed config entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "router-mac"},
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.data = {}
    if not hasattr(ph_hass, "async_create_task"):
        ph_hass.async_create_task = MagicMock()

    dt_ent = MagicMock(
        entity_id="device_tracker.tracked_device",
        domain=Platform.DEVICE_TRACKER,
        unique_id=f"{entry.unique_id}_mac_aabbccddeeff",
        device_id="tracker-device-no-parent",
    )
    sensor_ent = MagicMock(
        entity_id="sensor.system_uptime",
        domain=Platform.SENSOR,
        unique_id=f"{entry.unique_id}_system_uptime",
    )
    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", MagicMock(return_value=er_reg))
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        MagicMock(return_value=[dt_ent, sensor_ent]),
    )

    tracker_without_parent = MagicMock(id="tracker-device-no-parent", via_device_id=None)
    non_tracker_no_parent = MagicMock(id="nontracker-no-parent-device", via_device_id=None)
    dr_reg = MagicMock()
    dr_reg.async_update_device = MagicMock()
    monkeypatch.setattr(dr, "async_get", lambda hass: dr_reg)
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        MagicMock(return_value=[tracker_without_parent, non_tracker_no_parent]),
    )

    await init_mod._async_update_listener(ph_hass, entry)

    er_reg.async_remove.assert_called_once_with(dt_ent.entity_id)
    assert (
        call(tracker_without_parent.id, remove_config_entry_id=entry.entry_id)
        in dr_reg.async_update_device.mock_calls
    )
    assert (
        call(
            non_tracker_no_parent.id,
            remove_config_entry_id=entry.entry_id,
        )
        not in dr_reg.async_update_device.mock_calls
    )
    assert (
        call(non_tracker_no_parent.id, remove_config_entry_id=entry.entry_id, via_device_id=None)
        not in dr_reg.async_update_device.mock_calls
    )
    assert dr_reg.async_update_device.call_count == 1


@pytest.mark.asyncio
async def test_async_update_listener_detaches_tracker_device_without_entity(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Detach a router-linked tracker device after its entity was already removed.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "router-mac"},
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.data = {}

    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", MagicMock(return_value=er_reg))
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        MagicMock(return_value=[]),
    )

    router_device = MagicMock(
        id="router-device-id",
        identifiers={(DOMAIN, "router-mac")},
        via_device_id=None,
    )
    tracker_without_entity = MagicMock(
        id="tracker-without-entity",
        identifiers=set(),
        via_device_id=router_device.id,
        config_entries={entry.entry_id},
    )
    unrelated_device = MagicMock(
        id="unrelated-device",
        identifiers=set(),
        via_device_id="other-router-id",
        config_entries={entry.entry_id},
    )
    dr_reg = MagicMock()
    monkeypatch.setattr(dr, "async_get", MagicMock(return_value=dr_reg))
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        MagicMock(return_value=[router_device, tracker_without_entity, unrelated_device]),
    )

    await init_mod._async_update_listener(ph_hass, entry)

    dr_reg.async_update_device.assert_called_once_with(
        tracker_without_entity.id,
        remove_config_entry_id=entry.entry_id,
        via_device_id=None,
    )


@pytest.mark.asyncio
async def test_async_update_listener_detaches_tracker_when_router_and_entity_are_missing(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Detach a MAC tracker whose removed router remains as a stale parent.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "router-mac"},
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.data = {}

    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", MagicMock(return_value=er_reg))
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        MagicMock(return_value=[]),
    )

    tracker_without_router_or_entity = MagicMock(
        id="tracker-without-router-or-entity",
        identifiers=set(),
        connections={(dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:dd:ee:ff")},
        via_device_id="removed-router-device-id",
        config_entries={entry.entry_id},
    )
    unrelated_device = MagicMock(
        id="unrelated-device",
        identifiers=set(),
        connections=set(),
        via_device_id="unrelated-parent-id",
        config_entries={entry.entry_id},
    )
    dr_reg = MagicMock()
    dr_reg.async_get = MagicMock(return_value=None)
    monkeypatch.setattr(dr, "async_get", MagicMock(return_value=dr_reg))
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        MagicMock(return_value=[tracker_without_router_or_entity, unrelated_device]),
    )

    await init_mod._async_update_listener(ph_hass, entry)

    dr_reg.async_update_device.assert_called_once_with(
        tracker_without_router_or_entity.id,
        remove_config_entry_id=entry.entry_id,
        via_device_id=None,
    )


@pytest.mark.asyncio
async def test_async_update_listener_preserves_existing_tracker_parent_when_parent_device_exists(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Keep a shared tracker parent when disabling tracking if that parent still exists.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "router-mac"},
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.data = {}
    if not hasattr(ph_hass, "async_create_task"):
        ph_hass.async_create_task = MagicMock()

    dt_ent = MagicMock(
        entity_id="device_tracker.shared_tracker",
        domain=Platform.DEVICE_TRACKER,
        unique_id=f"{entry.unique_id}_mac_aabbccddeeff",
        device_id="shared-device",
    )
    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", MagicMock(return_value=er_reg))
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        MagicMock(return_value=[dt_ent]),
    )

    shared_parent = MagicMock(id="shared-router-device-id")
    shared_tracker = MagicMock(
        id="shared-device",
        identifiers=set(),
        via_device_id=shared_parent.id,
        config_entries={entry.entry_id},
    )
    dr_reg = MagicMock()
    dr_reg.async_update_device = MagicMock()
    dr_reg.async_get = MagicMock(return_value=shared_parent)
    monkeypatch.setattr(dr, "async_get", MagicMock(return_value=dr_reg))
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        MagicMock(return_value=[shared_tracker]),
    )

    await init_mod._async_update_listener(ph_hass, entry)

    er_reg.async_remove.assert_called_once_with(dt_ent.entity_id)
    dr_reg.async_get.assert_called_once_with(shared_parent.id)
    dr_reg.async_update_device.assert_called_once_with(
        shared_tracker.id, remove_config_entry_id=entry.entry_id
    )
    assert (
        call(shared_tracker.id, remove_config_entry_id=entry.entry_id, via_device_id=None)
        not in dr_reg.async_update_device.mock_calls
    )


@pytest.mark.asyncio
async def test_async_update_listener_reparents_tracker_link_to_remaining_opnsense_router(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Disabling tracking reassigns shared tracker parent to surviving OPNsense router.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "router-mac"},
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    setattr(entry.runtime_data, SHOULD_RELOAD, True)

    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.data = {}
    if not hasattr(ph_hass, "async_create_task"):
        ph_hass.async_create_task = MagicMock()

    dt_ent = MagicMock(
        entity_id="device_tracker.living_room_device",
        domain=Platform.DEVICE_TRACKER,
        unique_id=f"{entry.unique_id}_mac_aabbccddeeff",
        device_id="shared-device",
    )
    sensor_ent = MagicMock(
        entity_id="sensor.system_uptime",
        domain=Platform.SENSOR,
        unique_id=f"{entry.unique_id}_system_uptime",
    )
    er_reg = MagicMock()
    monkeypatch.setattr(er, "async_get", MagicMock(return_value=er_reg))
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        MagicMock(return_value=[dt_ent, sensor_ent]),
    )

    router_device = MagicMock(
        id="router-device-id",
        identifiers={(DOMAIN, "router-mac")},
        via_device_id=None,
    )
    surviving_opnsense = MagicMock(
        entry_id="survive-entry-a",
        domain=DOMAIN,
        data={CONF_DEVICE_UNIQUE_ID: "survive-a"},
    )
    surviving_router = MagicMock(id="survivor-a-router")
    linked_to_router = MagicMock(
        id="shared-device",
        via_device_id=router_device.id,
        config_entries={
            entry.entry_id,
            surviving_opnsense.entry_id,
        },
    )
    linked_to_other_router = MagicMock(id="other-device", via_device_id="other-device-id")
    no_parent = MagicMock(id="noparent-device", via_device_id=None)
    async_get_entry_map = {
        entry.entry_id: entry,
        surviving_opnsense.entry_id: surviving_opnsense,
    }
    ph_hass.config_entries.async_get_entry = MagicMock(side_effect=async_get_entry_map.get)
    identifier_router_map = {
        (DOMAIN, "router-mac"): router_device,
        (DOMAIN, "survive-a"): surviving_router,
    }
    dr_reg = MagicMock()

    def get_device(
        *,
        identifiers: set[tuple[str, str]] | None = None,
        **kwargs: Any,
    ) -> Any:
        if identifiers is None:
            return None
        key = next(iter(identifiers))
        return identifier_router_map.get(key)

    dr_reg.async_get_device = MagicMock(side_effect=get_device)
    dr_reg.async_get_device_by_identifier.side_effect = lambda identifier, _config_entry_id: (
        get_device(identifiers={identifier})
    )
    monkeypatch.setattr(dr, "async_get", MagicMock(return_value=dr_reg))
    monkeypatch.setattr(
        dr,
        "async_entries_for_config_entry",
        MagicMock(
            return_value=[
                router_device,
                linked_to_router,
                linked_to_other_router,
                no_parent,
            ]
        ),
    )

    await init_mod._async_update_listener(ph_hass, entry)

    er_reg.async_remove.assert_called_once_with(dt_ent.entity_id)
    assert call(sensor_ent.entity_id) not in er_reg.async_remove.mock_calls
    dr_reg.async_update_device.assert_called_once_with(
        linked_to_router.id,
        remove_config_entry_id=entry.entry_id,
        via_device_id="survivor-a-router",
    )
    assert (
        call(
            linked_to_other_router.id,
            via_device_id=None,
        )
        not in dr_reg.async_update_device.mock_calls
    )
    assert (
        call(no_parent.id, remove_config_entry_id=entry.entry_id)
        not in dr_reg.async_update_device.mock_calls
    )
    assert (
        call(no_parent.id, remove_config_entry_id=entry.entry_id, via_device_id=None)
        not in dr_reg.async_update_device.mock_calls
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "patch_requirements", [True, False], ids=["patched", "installed-aiopnsense"]
)
async def test_async_setup_entry_firmware_below_min(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    patch_requirements: bool,
) -> None:
    """Firmware below the aiopnsense minimum creates an error issue and aborts setup.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        patch_requirements (bool): Whether to inject synthetic requirements instead of using the
            installed aiopnsense thresholds.
    """
    if patch_requirements:
        requirements = TEST_FIRMWARE_REQUIREMENTS
        monkeypatch.setattr(
            OPNsenseClient, "get_firmware_requirements", staticmethod(lambda: requirements)
        )
        firmware = FIRMWARE_BELOW_MIN
    else:
        requirements = OPNsenseClient.get_firmware_requirements()
        firmware = "1.0"
    patch_opnsense_client(monkeypatch, init_mod, fake_client(firmware_version=firmware))
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )
    create_issue_mock = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue_mock)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        }
    )
    # use hass fixture for aiohttp helpers
    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data.setdefault("aiohttp_connector", {})

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is False

    min_issue_id, _ = _firmware_issue_ids("dev1", requirements)
    create_issue_mock.assert_called_once()
    call_args = create_issue_mock.call_args
    assert call_args.args[1:3] == (DOMAIN, min_issue_id)
    assert call_args.kwargs["severity"] == ir.IssueSeverity.ERROR
    assert call_args.kwargs["translation_key"] == "below_min_firmware"
    assert call_args.kwargs["translation_placeholders"]["min_firmware"] == requirements.minimum
    assert call_args.kwargs["translation_placeholders"]["firmware"] == firmware


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "firmware_version",
    [
        pytest.param(TEST_FIRMWARE_REQUIREMENTS.minimum, id="at-minimum"),
        pytest.param(FIRMWARE_BETWEEN_MIN_AND_RECOMMENDED, id="between-minimum-and-recommended"),
    ],
)
async def test_async_setup_entry_firmware_below_recommended(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    firmware_requirements: OPNsenseClient.FirmwareRequirements,
    firmware_version: str,
) -> None:
    """Firmware below the recommended version creates a warning, clears any stale below-minimum error, and continues.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        firmware_requirements (OPNsenseClient.FirmwareRequirements): Requirements reported by aiopnsense.
        firmware_version (str): Firmware reported by the mocked client.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client(firmware_version=firmware_version))
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )
    create_issue_mock = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue_mock)
    delete_issue_mock = MagicMock()
    monkeypatch.setattr(ir, "async_delete_issue", delete_issue_mock)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        }
    )
    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = AsyncMock()
    hass.data.setdefault("aiohttp_connector", {})

    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True

    min_issue_id, recommended_issue_id = _firmware_issue_ids("dev1", firmware_requirements)
    create_issue_mock.assert_called_once()
    call_args = create_issue_mock.call_args
    assert call_args.args[1:3] == (DOMAIN, recommended_issue_id)
    assert call_args.kwargs["severity"] == ir.IssueSeverity.WARNING
    assert call_args.kwargs["translation_key"] == "below_recommended_firmware"
    assert (
        call_args.kwargs["translation_placeholders"]["recommended_firmware"]
        == firmware_requirements.recommended
    )
    assert call_args.kwargs["translation_placeholders"]["firmware"] == firmware_version
    deleted_issue_ids = [c.args[2] for c in delete_issue_mock.call_args_list if len(c.args) > 2]
    assert min_issue_id in deleted_issue_ids
    assert recommended_issue_id not in deleted_issue_ids


@pytest.mark.asyncio
async def test_migrate_2_to_3_missing_device_id(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_2_to_3 returns False when the client provides no Device ID.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(device_id=None)()
    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 2
    # set up hass fixture-like object for registry access
    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    # avoid touching real entity/device registry and aiohttp helpers
    monkeypatch.setattr(er, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(dr, "async_get", lambda hass: MagicMock())
    res = await _migrate_2_to_3(hass, cfg, client)
    assert res is False


@pytest.mark.asyncio
async def test_migrate_2_to_3_success(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """_migrate_2_to_3 updates identifiers for a new Device ID without logging credentials.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        caplog (pytest.LogCaptureFixture): pytest fixture capturing log output.
    """
    client = fake_client(device_id="newdev")()

    # fake device entries and entity entries
    dev = MagicMock()
    dev.id = "d1"
    dev.identifiers = {("opnsense", "old")}

    ent = MagicMock()
    ent.entity_id = "sensor.x"
    ent.unique_id = "old"
    ent.device_id = "d1"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=ent.entity_id, unique_id="new")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [ent]
    )

    dr_reg = MagicMock()
    dr_reg.async_update_device = MagicMock(
        return_value=MagicMock(id=dev.id, identifiers={("opnsense", "newdev")})
    )
    monkeypatch.setattr(dr, "async_get", lambda hass: dr_reg)
    monkeypatch.setattr(
        dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [dev]
    )

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "test-key",
        CONF_PASSWORD: "test-secret",
    }
    cfg.version = 2
    cfg.entry_id = "e"
    cfg.unique_id = "old_unique"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)
    caplog.set_level("DEBUG")
    res = await _migrate_2_to_3(hass, cfg, client)
    assert res is True
    assert dr_reg.async_update_device.called, "device identifiers should be updated"
    assert er_reg.async_update_entity.called, "entity unique_ids should be updated"
    assert hass.config_entries.async_update_entry.called
    kwargs = hass.config_entries.async_update_entry.call_args.kwargs
    assert kwargs["version"] == 3
    assert kwargs["unique_id"] == "newdev"
    assert kwargs["data"][CONF_DEVICE_UNIQUE_ID] == "newdev"
    assert "test-key" not in caplog.text
    assert "test-secret" not in caplog.text


@pytest.mark.asyncio
async def test_migrate_2_to_3_normalizes_legacy_entity_unique_ids_with_slugify(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_2_to_3 should slugify legacy unique IDs with colons and case.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(device_id="newdev")()

    ent = MagicMock()
    ent.entity_id = "sensor.x"
    ent.unique_id = "AA:BB:CC"
    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=ent.entity_id, unique_id="updated")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [ent]
    )

    monkeypatch.setattr(dr, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 2
    cfg.entry_id = "e"
    cfg.unique_id = "old_unique"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    await _migrate_2_to_3(hass, cfg, client)
    expected_unique_id = slugify("newdev_mac_AA:BB:CC")
    er_reg.async_update_entity.assert_called_once_with(
        ent.entity_id, new_unique_id=expected_unique_id
    )


@pytest.mark.asyncio
async def test_migrate_2_to_3_returns_false_when_update_entry_fails(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_2_to_3 should fail when config entry update returns False.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(device_id="newdev")()

    monkeypatch.setattr(er, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [])
    monkeypatch.setattr(dr, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 2
    cfg.entry_id = "e"
    cfg.unique_id = "old_unique"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=False)

    res = await _migrate_2_to_3(hass, cfg, client)
    assert res is False


@pytest.mark.parametrize("threshold", ["minimum", "recommended"])
async def test_async_setup_entry_accepts_patch_of_firmware_threshold(
    threshold: str,
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    firmware_requirements: OPNsenseClient.FirmwareRequirements,
) -> None:
    """A patch release satisfies the firmware threshold it extends.

    Args:
        threshold (str): Requirement the Firewall runs a patch release of.
        monkeypatch (pytest.MonkeyPatch): Fixture used to replace dependencies.
        ph_hass (HomeAssistant): Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
        firmware_requirements (OPNsenseClient.FirmwareRequirements): Synthetic thresholds.
    """
    version = getattr(firmware_requirements, threshold)
    client = _make_valid_setup_client()
    client.get_host_firmware_version = AsyncMock(return_value=f"{version}p1")
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        lambda **_kwargs: client,
    )
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)
    monkeypatch.setattr(ph_hass.config_entries, "async_forward_entry_setups", AsyncMock())
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )

    assert await init_mod.async_setup_entry(ph_hass, entry) is True

    created = [call.args[2] for call in create_issue.call_args_list]
    assert not any("below_min_firmware" in issue_id for issue_id in created)
    assert any("below_recommended_firmware" in issue_id for issue_id in created) is (
        threshold == "minimum"
    )


@pytest.mark.asyncio
async def test_async_unload_entry_unload_fails(
    ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """async_unload_entry returns False and keeps runtime resources when unload fails.

    Args:
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry(entry_id="e_unload_fail")
    setattr(entry.runtime_data, LOADED_PLATFORMS, ["p1"])
    fake_client = MagicMock()
    fake_client.async_close = AsyncMock()
    fake_live_traffic = MagicMock()
    fake_live_traffic.async_shutdown = AsyncMock()
    setattr(entry.runtime_data, OPNSENSE_CLIENT, fake_client)
    entry.runtime_data.live_traffic_coordinator = fake_live_traffic

    hass = ph_hass
    # unload_platforms returns False
    hass.config_entries.async_unload_platforms = AsyncMock(return_value=False)
    hass.data = {DOMAIN: {entry.entry_id: fake_client}}
    res = await init_mod.async_unload_entry(hass, entry)
    assert res is False
    # hass.data should still have the entry
    assert entry.entry_id in hass.data[DOMAIN]
    fake_client.async_close.assert_not_awaited()
    fake_live_traffic.async_shutdown.assert_not_awaited()


@pytest.mark.asyncio
async def test_migrate_3_to_4_filesystem_and_remove(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_3_to_4 handles filesystem telemetry renames and removes connected_client_count entities.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(telemetry={"filesystems": [{"device": "/dev/sda1", "mountpoint": "/"}]})()

    # entities: one that maps telemetry_filesystems, one that is connected_client_count
    # make e1's unique_id include the processed device name so the migration will match
    e1 = MagicMock()
    e1.entity_id = "sensor.fs"
    e1.unique_id = "abc_telemetry_filesystems_slash_dev_slash_sda1"
    e2 = MagicMock()
    e2.entity_id = "sensor.clients"
    e2.unique_id = "something_connected_client_count"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=e1.entity_id, unique_id="updated")
    )
    er_reg.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [e1, e2]
    )

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)
    # avoid aiohttp connector creation
    res = await _migrate_3_to_4(hass, cfg, client)
    assert res is True
    # Ensure the connected_client_count entity was removed (called with entity_id)
    er_reg.async_remove.assert_called_once_with(e2.entity_id)
    # Ensure telemetry-mapped entity was updated with the expected new unique_id
    expected_new_unique_id = "abc_telemetry_filesystems_root"
    er_reg.async_update_entity.assert_called_once_with(
        e1.entity_id, new_unique_id=expected_new_unique_id
    )


@pytest.mark.asyncio
async def test_migrate_3_to_4_preserves_mixed_marker_precedence(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """Mixed legacy markers follow the original migration branch precedence.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(telemetry={"filesystems": []})()

    gateway_entity = MagicMock(
        entity_id="sensor.gateway",
        unique_id="abc_telemetry_gateway_lan_connected_client_count",
    )
    connected_entity = MagicMock(
        entity_id="sensor.clients",
        unique_id="abc_connected_client_count_telemetry_openvpn_vpn",
    )
    openvpn_entity = MagicMock(
        entity_id="sensor.openvpn",
        unique_id="abc_telemetry_openvpn_vpn",
    )

    entity_registry = MagicMock()
    entity_registry.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=gateway_entity.entity_id, unique_id="updated")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [gateway_entity, connected_entity, openvpn_entity],
    )

    config_entry = MagicMock(version=3, entry_id="e3")
    hass = MagicMock(spec=HomeAssistant)
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    result = await _migrate_3_to_4(hass, config_entry, client)

    assert result is True
    entity_registry.async_update_entity.assert_has_calls(
        [
            call(
                gateway_entity.entity_id,
                new_unique_id="abc_gateway_lan_connected_client_count",
            ),
            call(openvpn_entity.entity_id, new_unique_id="abc_openvpn_vpn"),
        ],
        any_order=True,
    )
    assert entity_registry.async_update_entity.call_count == 2
    entity_registry.async_remove.assert_called_once_with(connected_entity.entity_id)


@pytest.mark.asyncio
async def test_migrate_3_to_4_filesystem_preserves_unique_id_prefix(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """Filesystem remap should only replace the suffix after telemetry_filesystems_.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(telemetry={"filesystems": [{"device": "/dev/sda1", "mountpoint": "/"}]})()

    e1 = MagicMock()
    e1.entity_id = "sensor.fs"
    e1.unique_id = "slash_dev_slash_sda1_telemetry_filesystems_slash_dev_slash_sda1"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=e1.entity_id, unique_id="updated")
    )
    er_reg.async_remove = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [e1],
    )

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_3_to_4(hass, cfg, client)
    assert res is True
    er_reg.async_update_entity.assert_called_once_with(
        e1.entity_id,
        new_unique_id="slash_dev_slash_sda1_telemetry_filesystems_root",
    )


@pytest.mark.asyncio
async def test_migrate_3_to_4_filesystem_skips_and_non_root_mountpoint(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_3_to_4 skips unmapped entities and maps non-root filesystem mountpoints.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(
        telemetry={
            "filesystems": [
                {"device": "/dev/other", "mountpoint": "/unused"},
                {"device": "/dev/sdb1", "mountpoint": "/mnt/data"},
                {"device": "data", "mountpoint": "/data"},
            ]
        }
    )()

    matched = MagicMock()
    matched.entity_id = "sensor.fs_data"
    matched.unique_id = "abc_telemetry_filesystems_slash_dev_slash_sdb1"
    unmatched_filesystem = MagicMock()
    unmatched_filesystem.entity_id = "sensor.fs_missing"
    unmatched_filesystem.unique_id = "abc_telemetry_filesystems_slash_dev_slash_missing"
    unchanged_filesystem = MagicMock()
    unchanged_filesystem.entity_id = "sensor.fs_unchanged"
    unchanged_filesystem.unique_id = "abc_telemetry_filesystems_data"
    unknown_sensor = MagicMock()
    unknown_sensor.entity_id = "sensor.unmapped"
    unknown_sensor.unique_id = "abc_unmapped"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=matched.entity_id, unique_id="updated")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [
            matched,
            unmatched_filesystem,
            unchanged_filesystem,
            unknown_sensor,
        ],
    )

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_3_to_4(hass, cfg, client)

    assert res is True
    er_reg.async_update_entity.assert_called_once_with(
        matched.entity_id, new_unique_id="abc_telemetry_filesystems_mnt_data"
    )


@pytest.mark.asyncio
async def test_migrate_3_to_4_skips_filesystems_when_telemetry_is_not_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_migrate_3_to_4 should defer filesystem remaps when telemetry is invalid.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    class Client:
        """Fake client returning invalid telemetry during migration."""

        async def get_telemetry(self) -> None:
            """Return an invalid telemetry payload for migration hardening."""
            return

    client = Client()

    interface_entity = MagicMock()
    interface_entity.entity_id = "sensor.interface"
    interface_entity.unique_id = "abc_telemetry_interface_lan"
    filesystem_entity = MagicMock()
    filesystem_entity.entity_id = "sensor.fs"
    filesystem_entity.unique_id = "abc_telemetry_filesystems_slash_dev_slash_sda1"

    entity_registry = MagicMock()
    entity_registry.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=interface_entity.entity_id, unique_id="updated")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [interface_entity, filesystem_entity],
    )

    config_entry = MagicMock()
    config_entry.version = 3
    config_entry.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    result = await _migrate_3_to_4(hass, config_entry, cast("OPNsenseClient", client))

    assert result is False
    entity_registry.async_update_entity.assert_called_once_with(
        interface_entity.entity_id,
        new_unique_id="abc_interface_lan",
    )
    hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "telemetry",
    [
        {"filesystems": None},
        {"filesystems": [None]},
        {
            "filesystems": [
                {"device": None, "mountpoint": "/"},
                {"device": "/dev/sda1", "mountpoint": None},
            ]
        },
        {"filesystems": [{"mountpoint": "/"}]},
        {"filesystems": [{"device": "/dev/sda1"}]},
        {"filesystems": [{"device": 7, "mountpoint": "/"}]},
        {},
    ],
)
async def test_migrate_3_to_4_defers_filesystems_when_payload_is_invalid(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any, telemetry: dict[str, Any]
) -> None:
    """_migrate_3_to_4 should defer filesystem remaps when telemetry is invalid.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        telemetry (dict[str, Any]): Synthetic telemetry payload returned by the client.
    """
    client = fake_client(telemetry=telemetry)()

    filesystem_entity = MagicMock()
    filesystem_entity.entity_id = "sensor.fs"
    filesystem_entity.unique_id = "abc_telemetry_filesystems_slash_dev_slash_sda1"

    entity_registry = MagicMock()
    entity_registry.async_update_entity = MagicMock(
        return_value=MagicMock(entity_id=filesystem_entity.entity_id, unique_id="updated")
    )
    monkeypatch.setattr(er, "async_get", lambda hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        lambda registry, config_entry_id: [filesystem_entity],
    )

    config_entry = MagicMock()
    config_entry.version = 3
    config_entry.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    result = await _migrate_3_to_4(hass, config_entry, client)

    assert result is False
    entity_registry.async_update_entity.assert_not_called()
    hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_3_to_4_returns_false_when_update_entry_fails(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_3_to_4 should fail when config entry update returns False.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(telemetry={})()
    monkeypatch.setattr(er, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=False)

    res = await _migrate_3_to_4(hass, cfg, client)

    assert res is False


@pytest.mark.asyncio
async def test_migrate_2_to_3_handles_entity_update_value_error(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """When entity_registry.async_update_entity raises ValueError, migration continues.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(device_id="newdev")()

    # single entity that will cause async_update_entity to raise
    ent = MagicMock()
    ent.entity_id = "sensor.x"
    ent.unique_id = "old"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(side_effect=ValueError("bad entity"))
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(
        er, "async_entries_for_config_entry", lambda registry, config_entry_id: [ent]
    )

    # no devices to update
    monkeypatch.setattr(dr, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 2
    cfg.entry_id = "e"
    cfg.unique_id = "old_unique"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_2_to_3(hass, cfg, client)
    assert res is True
    # ensure we attempted to update the entity (which raised) and migration completed
    er_reg.async_update_entity.assert_called_once_with(ent.entity_id, new_unique_id=ANY)
    assert hass.config_entries.async_update_entry.called


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [KeyError("k"), ValueError("v")])
async def test_migrate_3_to_4_handles_remove_exceptions(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any, exc: BaseException | None
) -> None:
    """If entity_registry.async_remove raises KeyError/ValueError, migration fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        exc (BaseException | None): Exception supplied to the simulated context exit.
    """
    client = fake_client(telemetry={})()

    e = MagicMock()
    e.entity_id = "sensor.clients"
    e.unique_id = "something_connected_client_count"

    er_reg = MagicMock()
    er_reg.async_remove = MagicMock(side_effect=exc)
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [e])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_3_to_4(hass, cfg, client)
    assert res is False
    er_reg.async_remove.assert_called_once_with(e.entity_id)
    hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_3_to_4_handles_update_value_error(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """If entity_registry.async_update_entity raises ValueError, migration fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    client = fake_client(telemetry={})()

    e = MagicMock()
    e.entity_id = "sensor.if"
    e.unique_id = "abc_telemetry_interface_eth0"

    er_reg = MagicMock()
    er_reg.async_update_entity = MagicMock(side_effect=ValueError("bad update"))
    monkeypatch.setattr(er, "async_get", lambda hass: er_reg)
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [e])

    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 3
    cfg.entry_id = "e3"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_3_to_4(hass, cfg, client)
    assert res is False
    er_reg.async_update_entity.assert_called_once()
    hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("version", "failing_fn"),
    [
        (1, "_migrate_1_to_2"),
        (2, "_migrate_2_to_3"),
        (3, "_migrate_3_to_4"),
        (4, "_migrate_4_to_5"),
    ],
)
async def test_async_migrate_entry_returns_false_when_submigration_fails(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, version: Any, failing_fn: Any
) -> None:
    """async_migrate_entry should return False when a sub-migration returns False.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        version (Any): Migration or firmware version exercised by the scenario.
        failing_fn (Any): Integration operation replaced with a failing test double.
    """
    # make the targeted sub-migration return False
    monkeypatch.setattr(init_mod, failing_fn, AsyncMock(return_value=False))
    client = MagicMock()
    client.async_close = AsyncMock()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    cfg = MagicMock()
    cfg.version = version
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }

    # call with a real hass fixture
    res = await init_mod.async_migrate_entry(ph_hass, cfg)
    assert res is False
    if version == 1:
        create_client.assert_not_called()
        client.async_close.assert_not_awaited()
    else:
        create_client.assert_called_once()
        client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [OPNsenseTimeoutError, OPNsenseConnectionError, OPNsenseError])
async def test_async_migrate_entry_defers_when_migration_client_raises_opnsense_error(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, exc: type[BaseException]
) -> None:
    """async_migrate_entry should return False when migration-client creation fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
    """
    migration_exc = exc("temporary failure")
    create_client = MagicMock(side_effect=migration_exc)
    monkeypatch.setattr(init_mod, "create_opnsense_client_from_config_entry", create_client)

    cfg = MagicMock()
    cfg.version = 2
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }

    res = await init_mod.async_migrate_entry(ph_hass, cfg)
    assert res is False
    create_client.assert_called_once_with(
        hass=ph_hass,
        config_entry=cfg,
        throw_errors=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [OPNsenseTimeoutError, OPNsenseConnectionError, OPNsenseError])
async def test_async_migrate_entry_defers_when_v2_to_3_fails_with_opnsense_error(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, exc: type[BaseException]
) -> None:
    """async_migrate_entry should return False when v2->v3 raises OPNsense errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
    """
    client = MagicMock()
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        MagicMock(return_value=client),
    )
    monkeypatch.setattr(
        init_mod, "_migrate_2_to_3", AsyncMock(side_effect=exc("temporary failure"))
    )

    cfg = MagicMock()
    cfg.version = 2
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }

    res = await init_mod.async_migrate_entry(ph_hass, cfg)
    assert res is False
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("exc", [OPNsenseTimeoutError, OPNsenseConnectionError, OPNsenseError])
async def test_async_migrate_entry_defers_when_v3_to_4_fails_with_opnsense_error(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, exc: type[BaseException]
) -> None:
    """async_migrate_entry should return False when v3->v4 raises OPNsense errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        exc (type[BaseException]): Exception supplied to the simulated context exit.
    """
    client = MagicMock()
    client.async_close = AsyncMock()
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        MagicMock(return_value=client),
    )
    monkeypatch.setattr(
        init_mod, "_migrate_3_to_4", AsyncMock(side_effect=exc("temporary failure"))
    )

    cfg = MagicMock()
    cfg.version = 3
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }

    res = await init_mod.async_migrate_entry(ph_hass, cfg)
    assert res is False
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [2, 3, 4])
async def test_async_migrate_entry_returns_false_when_migration_client_missing(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any, version: int
) -> None:
    """async_migrate_entry should fail client-backed migrations without a client.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        version (int): Migration or firmware version exercised by the scenario.
    """
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: None
    )

    cfg = MagicMock()
    cfg.version = version
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.title = "router"

    res = await init_mod.async_migrate_entry(ph_hass, cfg)

    assert res is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "firmware_version",
    [
        pytest.param(TEST_FIRMWARE_REQUIREMENTS.recommended, id="at-recommended"),
        pytest.param(FIRMWARE_ABOVE_RECOMMENDED, id="above-recommended"),
    ],
)
async def test_async_setup_entry_firmware_at_or_above_recommended_deletes_threshold_issues(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    firmware_requirements: OPNsenseClient.FirmwareRequirements,
    firmware_version: str,
) -> None:
    """Firmware at or above the recommended version deletes both firmware issues and creates none.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        firmware_requirements (OPNsenseClient.FirmwareRequirements): Requirements reported by aiopnsense.
        firmware_version (str): Firmware reported by the mocked client.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client(firmware_version=firmware_version))
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )
    create_issue_mock = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue_mock)
    delete_issue_mock = MagicMock()
    monkeypatch.setattr(ir, "async_delete_issue", delete_issue_mock)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        }
    )
    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()
    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True

    min_issue_id, recommended_issue_id = _firmware_issue_ids("dev1", firmware_requirements)
    deleted_issue_ids = [c.args[2] for c in delete_issue_mock.call_args_list if len(c.args) > 2]
    assert min_issue_id in deleted_issue_ids
    assert recommended_issue_id in deleted_issue_ids
    create_issue_mock.assert_not_called()


@pytest.mark.asyncio
async def test_async_setup_entry_with_device_tracker_enabled(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    coordinator_capture: Any,
    fake_client: Any,
    fake_coordinator: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Device tracker option creates a device-tracker coordinator and triggers initial refresh.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        coordinator_capture (Any): Capture object recording constructed coordinators.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        fake_coordinator (Any): Mock coordinator installed for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    patch_opnsense_client(monkeypatch, init_mod, fake_client())
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", coordinator_capture.factory(fake_coordinator)
    )

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={CONF_DEVICE_TRACKER_ENABLED: True},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()
    res = await init_mod.async_setup_entry(hass, entry)
    assert res is True
    device_tracker_coordinator = entry.runtime_data.device_tracker_coordinator
    assert device_tracker_coordinator in coordinator_capture.instances
    assert device_tracker_coordinator.refreshed is True


@pytest.mark.asyncio
async def test_async_setup_entry_recreates_marker_issue_when_main_refresh_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Marker-backed main refresh failures should recreate the mismatch issue.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    coordinator = _make_setup_coordinator()
    coordinator.async_config_entry_first_refresh = AsyncMock(
        side_effect=ConfigEntryNotReady("main refresh failed")
    )
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    with pytest.raises(ConfigEntryNotReady, match="main refresh failed"):
        await init_mod.async_setup_entry(hass, entry)

    hass.config_entries.async_forward_entry_setups.assert_not_awaited()
    assert create_issue.call_count >= 2
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["translation_key"] == "device_id_mismatched"
    assert issue_kwargs["translation_placeholders"] == {
        "entry_title": entry.title,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.runtime_data is None
    assert entry.entry_id not in hass.data.get(DOMAIN, {})


@pytest.mark.asyncio
async def test_async_setup_entry_cleans_up_when_device_tracker_refresh_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should clean up when device-tracker setup fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    main_coordinator = _make_setup_coordinator()
    device_tracker_coordinator = _make_setup_coordinator()
    device_tracker_coordinator.async_config_entry_first_refresh = AsyncMock(
        side_effect=RuntimeError("device tracker refresh failed")
    )

    coordinators = [main_coordinator, device_tracker_coordinator]

    def _coordinator_factory(**_kwargs: Any) -> Any:
        """Return setup coordinators in creation order.

        Args:
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return coordinators.pop(0)

    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", _coordinator_factory)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
        },
        options={CONF_DEVICE_TRACKER_ENABLED: True},
    )

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}

    with pytest.raises(RuntimeError, match="device tracker refresh failed"):
        await init_mod.async_setup_entry(hass, entry)

    main_coordinator.async_shutdown.assert_awaited_once()
    device_tracker_coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.entry_id not in hass.data.get(DOMAIN, {})


@pytest.mark.asyncio
async def test_async_setup_entry_recreates_marker_issue_when_device_tracker_refresh_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Marker-backed device-tracker setup failures should recreate the mismatch issue.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    main_coordinator = _make_setup_coordinator()
    device_tracker_coordinator = _make_setup_coordinator()
    device_tracker_coordinator.async_config_entry_first_refresh = AsyncMock(
        side_effect=RuntimeError("device tracker refresh failed")
    )

    coordinators = [main_coordinator, device_tracker_coordinator]

    def _coordinator_factory(**_kwargs: Any) -> Any:
        """Return setup coordinators in creation order.

        Args:
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return coordinators.pop(0)

    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", _coordinator_factory)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: True},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.marker = RepairMarker(
        version=1,
        old_device_id="old-dev",
        new_device_id="dev1",
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    with pytest.raises(RuntimeError, match="device tracker refresh failed"):
        await init_mod.async_setup_entry(hass, entry)

    reconciliation.prepare.assert_not_called()
    reconciliation.require_platforms_complete.assert_not_called()
    reconciliation.finalize.assert_not_called()
    assert create_issue.call_count >= 2
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    main_coordinator.async_shutdown.assert_awaited_once()
    device_tracker_coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.runtime_data is None
    assert entry.entry_id not in hass.data.get(DOMAIN, {})


@pytest.mark.asyncio
async def test_async_setup_entry_cleans_up_when_platform_forwarding_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should clean up when platform forwarding fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    remove_listener = MagicMock()
    entry.add_update_listener = MagicMock(return_value=remove_listener)
    entry.async_on_unload = MagicMock(return_value=None)

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=RuntimeError("platform forwarding failed")
    )
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}

    with pytest.raises(RuntimeError, match="platform forwarding failed"):
        await init_mod.async_setup_entry(hass, entry)

    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    entry.add_update_listener.assert_not_called()
    entry.async_on_unload.assert_not_called()
    remove_listener.assert_not_called()
    assert entry.runtime_data is None
    assert entry.entry_id not in hass.data.get(DOMAIN, {})


@pytest.mark.asyncio
async def test_async_setup_entry_recreates_marker_issue_when_platform_forwarding_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Marker-backed reconciliation should recreate issue if forwarding fails.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.marker = RepairMarker(
        version=1,
        old_device_id="old-dev",
        new_device_id="dev1",
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=RuntimeError("platform forwarding failed")
    )
    ph_hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    ph_hass.config_entries.async_reload = MagicMock()
    ph_hass.data = {}
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    with pytest.raises(RuntimeError, match="platform forwarding failed"):
        await init_mod.async_setup_entry(ph_hass, entry)

    reconciliation.prepare.assert_called_once_with()
    reconciliation.require_platforms_complete.assert_not_called()
    reconciliation.finalize.assert_not_called()
    assert create_issue.call_count >= 2
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    ph_hass.config_entries.async_unload_platforms.assert_awaited_once()
    coordinator.async_shutdown.assert_awaited_once()
    client.async_close.assert_awaited_once()
    assert entry.runtime_data is None
    assert entry.entry_id not in ph_hass.data.get(DOMAIN, {})


@pytest.mark.asyncio
async def test_async_setup_entry_recreates_marker_issue_when_platform_forwarding_cleanup_fails(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Marker cleanup failures should keep runtime after forwarding exception.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.marker = RepairMarker(
        version=1,
        old_device_id="old-dev",
        new_device_id="dev1",
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=RuntimeError("platform forwarding failed")
    )
    ph_hass.config_entries.async_unload_platforms = AsyncMock(return_value=False)
    ph_hass.config_entries.async_reload = MagicMock()
    ph_hass.data = {}
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    with pytest.raises(RuntimeError, match="platform forwarding failed"):
        await init_mod.async_setup_entry(ph_hass, entry)

    reconciliation.prepare.assert_called_once_with()
    assert ph_hass.config_entries.async_unload_platforms.await_count == 1
    assert create_issue.call_count >= 2
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    assert entry.runtime_data is not None
    assert entry.runtime_data.coordinator is coordinator
    assert entry.runtime_data.opnsense_client is client
    coordinator.async_shutdown.assert_not_awaited()
    client.async_close.assert_not_awaited()
    assert ph_hass.data[DOMAIN][entry.entry_id] is client


@pytest.mark.asyncio
async def test_reconciliation_incomplete_platform_does_not_finalize_or_clear_marker(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """An unreported forwarded platform retains the marker and skips pruning.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.require_platforms_complete.side_effect = RepairReconciliationError(
        "platform discovery incomplete: sensor"
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    ph_hass.config_entries.async_forward_entry_setups.assert_awaited_once()
    reconciliation.prepare.assert_called_once_with()
    reconciliation.require_platforms_complete.assert_called_once()
    reconciliation.finalize.assert_not_called()
    reconciliation.mark_complete.assert_not_called()
    ph_hass.config_entries.async_unload_platforms.assert_awaited_once()
    assert ph_hass.config_entries.async_unload_platforms.await_args.args[0] is entry
    ph_hass.config_entries.async_update_entry.assert_not_called()
    assert entry.data[REPAIR_MARKER_KEY] == marker


async def _run_reconciliation_cleanup_unload(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    unload_result: bool | BaseException,
    preserve_runtime: bool,
) -> None:
    """Run a reconciliation cleanup attempt with a configurable unload outcome.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        unload_result (bool | BaseException): Success value or failure produced by platform unload.
        preserve_runtime (bool): Whether failed unload should retain runtime state.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    tracker_coordinator = _make_setup_coordinator()
    coordinators: list[Any] = [coordinator, tracker_coordinator]

    def _coordinator_factory(**_kwargs: Any) -> Any:
        """Return the base and tracker coordinators in setup order.

        Args:
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            Any: Configured object produced by the local test double.
        """
        return coordinators.pop(0)

    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", _coordinator_factory)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: True},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.require_platforms_complete.side_effect = RepairReconciliationError(
        "platforms still loading"
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    if isinstance(unload_result, BaseException):
        ph_hass.config_entries.async_unload_platforms = AsyncMock(side_effect=unload_result)
    else:
        ph_hass.config_entries.async_unload_platforms = AsyncMock(return_value=unload_result)
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    ph_hass.config_entries.async_unload_platforms.assert_awaited_once()
    if preserve_runtime:
        assert entry.runtime_data is not None
        assert entry.runtime_data.coordinator is coordinator
        assert entry.runtime_data.opnsense_client is client
        assert entry.runtime_data.device_tracker_coordinator is tracker_coordinator
        assert entry.data[REPAIR_MARKER_KEY] == marker
        coordinator.async_shutdown.assert_not_awaited()
        tracker_coordinator.async_shutdown.assert_not_awaited()
        client.async_close.assert_not_awaited()
        assert ph_hass.data.get(DOMAIN, {}).get(entry.entry_id) is client
    else:
        coordinator.async_shutdown.assert_awaited_once()
        tracker_coordinator.async_shutdown.assert_awaited_once()
        client.async_close.assert_awaited_once()
        assert entry.runtime_data is None
        assert entry.entry_id not in ph_hass.data.get(DOMAIN, {})


@pytest.mark.parametrize(
    ("unload_result", "preserve_runtime"),
    [
        (pytest.param(False, True, id="unload-false-preserves-runtime")),
        (pytest.param(HomeAssistantError("unload failed"), True, id="homeassistant-error")),
        (pytest.param(KeyError("entry key"), True, id="key-error")),
        (pytest.param(TimeoutError("unload timed out"), True, id="timeout-error")),
        (pytest.param(True, False, id="unload-success-tears-down-runtime")),
    ],
)
@pytest.mark.asyncio
async def test_reconciliation_cleanup_unload_outcomes(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    unload_result: bool | BaseException,
    preserve_runtime: bool,
) -> None:
    """Reconciliation cleanup handles unload outcomes with explicit runtime lifecycle expectations.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        unload_result (bool | BaseException): Success value or failure produced by platform unload.
        preserve_runtime (bool): Whether failed unload should retain runtime state.
    """
    await _run_reconciliation_cleanup_unload(
        monkeypatch=monkeypatch,
        ph_hass=ph_hass,
        make_config_entry=make_config_entry,
        unload_result=unload_result,
        preserve_runtime=preserve_runtime,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "unload_result",
    [
        pytest.param(False, id="false-result"),
        pytest.param(HomeAssistantError("unload error"), id="handled-error"),
    ],
)
async def test_unload_setup_platforms_after_reconciliation_failure_returns_false_for_failures(
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    unload_result: bool | BaseException,
) -> None:
    """Platform unload failures should be surfaced as failed cleanup results.

    Args:
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        unload_result (bool | BaseException): Return value or exception from the platform unload.
    """
    entry = make_config_entry()
    unload_platforms = AsyncMock()
    if isinstance(unload_result, BaseException):
        unload_platforms.side_effect = unload_result
    else:
        unload_platforms.return_value = unload_result
    ph_hass.config_entries.async_unload_platforms = unload_platforms

    result = await init_mod._unload_setup_platforms_after_reconciliation_failure(
        ph_hass, entry, [Platform.SENSOR]
    )
    assert result is False


@pytest.mark.asyncio
async def test_cleanup_reconciliation_failure_returns_platform_unload_result(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Marker creation should precede unload and the helper should return its unload result.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    entry = make_config_entry()
    events: list[str] = []
    repair_marker = MagicMock()
    repair_marker.old_device_id = "old-dev"
    repair_marker.new_device_id = "new-dev"
    issue_create = MagicMock()
    issue_create.side_effect = lambda *args, **kwargs: events.append("create_issue")
    monkeypatch.setattr(ir, "async_create_issue", issue_create)

    async def _unload_platforms(*args: Any, **kwargs: Any) -> bool:
        del args, kwargs
        events.append("unload_platforms")
        return True

    ph_hass.config_entries.async_unload_platforms = AsyncMock(side_effect=_unload_platforms)

    result = await init_mod._cleanup_reconciliation_failure(
        ph_hass,
        entry,
        [Platform.SENSOR],
        repair_marker,
    )

    assert result is True
    issue_create.assert_called_once()
    assert events == ["create_issue", "unload_platforms"]
    ph_hass.config_entries.async_unload_platforms.assert_awaited_once()


@pytest.mark.usefixtures("enable_custom_integrations")
@pytest.mark.parametrize(
    ("speedtest", "gateways", "repair_completes"),
    [
        pytest.param(None, {"WAN": {}}, True, id="unreadable-speedtest"),
        pytest.param({}, {"WAN": {}}, True, id="missing-availability"),
        pytest.param({"available": False}, {"WAN": {}}, True, id="missing-plugin"),
        pytest.param(
            {"available": True, "last": {"download": {"value": 100}}},
            {"WAN": {}},
            True,
            id="latest-only",
        ),
        pytest.param(None, None, False, id="unreadable-gateways"),
    ],
)
async def test_replacement_repair_reconciles_speedtest_registry(
    hass: HomeAssistant,
    entity_registry: er.EntityRegistry,
    monkeypatch: pytest.MonkeyPatch,
    speedtest: dict[str, object] | None,
    gateways: dict[str, object] | None,
    repair_completes: bool,
) -> None:
    """Repair should preserve unreadable Speedtest entries and reconcile readable inventory.

    Args:
        hass (HomeAssistant): Home Assistant instance running the integration.
        entity_registry (er.EntityRegistry): Home Assistant entity registry.
        monkeypatch (pytest.MonkeyPatch): Patch fixture for the OPNsense client boundary.
        speedtest (dict[str, object] | None): Speedtest inventory returned by the Firewall.
        gateways (dict[str, object] | None): Gateway inventory returned by the Firewall.
        repair_completes (bool): Whether setup should clear the repair marker.
    """
    client = _make_valid_setup_client()
    client.get_system_info = AsyncMock(return_value={"name": "Firewall"})
    client.reset_query_counts = AsyncMock()
    client.get_query_counts = AsyncMock(return_value=0)
    client.get_speedtest = AsyncMock(return_value=speedtest)
    client.get_gateways = AsyncMock(return_value=gateways)
    patch_opnsense_client(monkeypatch, init_mod, lambda **_kwargs: client)
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=5,
        unique_id="dev1",
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: build_repair_marker("Old Firewall", "dev1"),
            **dict.fromkeys(GRANULAR_SYNC_PREFIX, False),
            CONF_SYNC_SPEEDTEST: True,
            CONF_SYNC_GATEWAYS: True,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    entry.add_to_hass(hass)
    latest = entity_registry.async_get_or_create(
        "sensor", DOMAIN, "old_firewall_speedtest_last_download", config_entry=entry
    )
    average = entity_registry.async_get_or_create(
        "sensor",
        DOMAIN,
        "old_firewall_speedtest_average_latency",
        config_entry=entry,
        disabled_by=er.RegistryEntryDisabler.USER,
    )
    gateway = entity_registry.async_get_or_create(
        "sensor", DOMAIN, "old_firewall_gateway_wan_status", config_entry=entry
    )
    stale = entity_registry.async_get_or_create(
        "sensor", DOMAIN, "old_firewall_gateway_lan_status", config_entry=entry
    )

    assert await hass.config_entries.async_setup(entry.entry_id) is repair_completes
    await hass.async_block_till_done()

    assert (REPAIR_MARKER_KEY not in entry.data) is repair_completes
    assert (entity_registry.async_get(stale.entity_id) is None) is repair_completes
    assert entity_registry.async_get_entity_id("sensor", DOMAIN, "dev1_gateway_wan_status") == (
        gateway.entity_id
    )
    available = speedtest.get("available") if speedtest is not None else None
    for previous, unique_id in (
        (latest, "dev1_speedtest_last_download"),
        (average, "dev1_speedtest_average_latency"),
    ):
        current = entity_registry.async_get(previous.entity_id)
        if available is not False:
            assert current is not None
            assert current.unique_id == unique_id
            assert current.id == previous.id
            assert current.disabled_by == previous.disabled_by
        else:
            assert current is None
    if available is None:
        assert {
            row.entity_id
            for row in er.async_entries_for_config_entry(entity_registry, entry.entry_id)
            if row.unique_id.startswith("dev1_speedtest_")
        } == {latest.entity_id, average.entity_id}
    elif available is True:
        state = hass.states.get(latest.entity_id)
        assert state is not None
        assert float(state.state) == 100


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "clear_result",
    [
        pytest.param(False, id="false-result"),
        pytest.param(HomeAssistantError("storage failed"), id="homeassistant-error"),
        pytest.param(KeyError("entry removed"), id="key-error"),
    ],
)
async def test_reconciliation_marker_clear_failure_retains_marker(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    clear_result: bool | BaseException,
) -> None:
    """Marker-clear failures should preserve repair intent for retry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        clear_result (bool | BaseException): Return value or exception from marker clearing.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    update_entry = MagicMock()
    if isinstance(clear_result, BaseException):
        update_entry.side_effect = clear_result
    else:
        update_entry.return_value = clear_result
    ph_hass.config_entries.async_update_entry = update_entry
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    ph_hass.config_entries.async_forward_entry_setups.assert_awaited_once()
    reconciliation.require_platforms_complete.assert_called_once()
    reconciliation.finalize.assert_called_once_with()
    update_entry.assert_called_once()
    reconciliation.mark_complete.assert_not_called()
    assert entry.data[REPAIR_MARKER_KEY] == marker


@pytest.mark.asyncio
async def test_async_setup_entry_deletes_stale_device_id_mismatch_issue(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """A matching device ID should clear any stale startup mismatch issue.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_reload = AsyncMock()
    delete_issue = MagicMock()
    monkeypatch.setattr(ir, "async_delete_issue", delete_issue)
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is True
    expected_issue_id = f"{entry.entry_id}_device_id_mismatched"
    deleted_issue_ids = [call[0][2] for call in delete_issue.call_args_list if len(call[0]) > 2]
    assert expected_issue_id in deleted_issue_ids


@pytest.mark.asyncio
async def test_async_setup_entry_preserves_marker_and_skips_stale_issue_delete(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """An active repair marker should skip stale mismatch issue deletion until reconcile completes.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    ph_hass.config_entries.async_reload = AsyncMock()
    delete_issue = MagicMock()
    monkeypatch.setattr(ir, "async_delete_issue", delete_issue)
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is True
    delete_issue_ids = [call[0][2] for call in delete_issue.call_args_list if len(call[0]) > 2]
    assert f"{entry.entry_id}_device_id_mismatched" not in delete_issue_ids
    min_issue_id, recommended_issue_id = _firmware_issue_ids(
        entry.data[CONF_DEVICE_UNIQUE_ID], OPNsenseClient.get_firmware_requirements()
    )
    assert min_issue_id in delete_issue_ids
    assert recommended_issue_id in delete_issue_ids
    ph_hass.config_entries.async_forward_entry_setups.assert_awaited_once()
    ph_hass.config_entries.async_update_entry.assert_called_once()
    reconciliation.require_platforms_complete.assert_called_once()
    reconciliation.finalize.assert_called_once_with()
    reconciliation.mark_complete.assert_called_once()


@pytest.mark.parametrize(
    ("router_device_id", "expects_delete_issue"),
    [
        pytest.param(None, False, id="missing-router-id"),
        pytest.param("", False, id="blank-router-id"),
        pytest.param("   ", False, id="whitespace-router-id"),
        pytest.param(123, False, id="non-string-router-id"),
        pytest.param("dev1", True, id="valid-matching-router-id"),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_deletes_stale_mismatch_issue_only_on_matching_valid_ids(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    fake_client: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    router_device_id: Any,
    expects_delete_issue: bool,
) -> None:
    """Only delete stale mismatch issues when configured and observed IDs are both valid and equal.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        router_device_id (Any): Identifier of the router device in the registry.
        expects_delete_issue (bool): Whether setup should clear the repair issue.
    """
    create_client = MagicMock(side_effect=fake_client(device_id=router_device_id))
    patch_opnsense_client(monkeypatch, init_mod, create_client)
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_reload = AsyncMock()
    delete_issue = MagicMock()
    monkeypatch.setattr(ir, "async_delete_issue", delete_issue)
    ph_hass.data = {}

    if expects_delete_issue:
        assert await init_mod.async_setup_entry(ph_hass, entry) is True
    else:
        with pytest.raises(ConfigEntryNotReady, match="usable Hardware ID"):
            await init_mod.async_setup_entry(ph_hass, entry)
        ph_hass.config_entries.async_forward_entry_setups.assert_not_awaited()

    expected_issue_id = f"{entry.entry_id}_device_id_mismatched"
    delete_issue_ids = [call[0][2] for call in delete_issue.call_args_list if len(call[0]) > 2]
    if expects_delete_issue:
        assert expected_issue_id in delete_issue_ids
    else:
        assert expected_issue_id not in delete_issue_ids


@pytest.mark.asyncio
async def test_reconciliation_prepare_failure_recreates_marker_issue_without_unloading_platforms(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Reconciliation preflight failures emit retryable marker issue and skip platform unload.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)
    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    reconciliation = MagicMock()
    reconciliation.marker = parse_repair_marker(entry)
    reconciliation.prepare.side_effect = RepairReconciliationError("prepare failed")
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_unload_platforms = AsyncMock(return_value=True)
    ph_hass.config_entries.async_reload = AsyncMock()
    ph_hass.config_entries.async_update_entry = MagicMock(return_value=True)
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)
    ph_hass.data = {}

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    expected_issue_id = f"{entry.entry_id}_device_id_mismatched"
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert create_issue.call_count >= 2
    assert issue_kwargs["issue_id"] == expected_issue_id
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    ph_hass.config_entries.async_unload_platforms.assert_not_awaited()
    ph_hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "router_device_id",
    [
        pytest.param(None, id="missing-router-id"),
        pytest.param("", id="blank-router-id"),
        pytest.param("   ", id="whitespace-router-id"),
        pytest.param(123, id="non-string-router-id"),
        pytest.param("other-dev", id="other-valid-router-id"),
    ],
)
async def test_async_setup_entry_recreates_marker_issue_on_probe_mismatch_before_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    router_device_id: Any,
) -> None:
    """Marker-backed mismatch should recreate the issue and stop before platform setup.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        router_device_id (Any): Identifier of the router device in the registry.
    """
    client = _make_valid_setup_client()

    async def _get_device_unique_id(expected_id: str | None = None) -> Any:
        """Return a probe value that triggers marker-based probe mismatch.

        Returns:
            Any: Configured object produced by the local test double.

        Args:
            expected_id (str | None): Identifier expected from the lookup.
        """
        return router_device_id

    client.get_device_unique_id = _get_device_unique_id
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    marker = {"version": 1, "old_device_id": "old-dev", "new_device_id": "dev1"}
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: marker,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
        unique_id="dev1",
    )
    ph_hass.config_entries.async_forward_entry_setups = AsyncMock(return_value=True)
    ph_hass.config_entries.async_unload_platforms = AsyncMock()
    ph_hass.config_entries.async_reload = MagicMock()
    create_issue = MagicMock()
    monkeypatch.setattr(ir, "async_create_issue", create_issue)

    if init_mod.is_valid_device_id(router_device_id):
        assert await init_mod.async_setup_entry(ph_hass, entry) is False
    else:
        with pytest.raises(ConfigEntryNotReady, match="usable Hardware ID"):
            await init_mod.async_setup_entry(ph_hass, entry)
    assert ph_hass.config_entries.async_forward_entry_setups.await_count == 0
    assert ph_hass.config_entries.async_unload_platforms.await_count == 0
    assert create_issue.call_count >= 1
    issue_kwargs = create_issue.call_args_list[0].kwargs
    assert issue_kwargs["issue_id"] == f"{entry.entry_id}_device_id_mismatched"
    assert issue_kwargs["is_fixable"] is True
    assert issue_kwargs["is_persistent"] is False
    assert issue_kwargs["data"] == {
        "entry_id": entry.entry_id,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    assert issue_kwargs["translation_placeholders"] == {
        "entry_title": entry.title,
        "old_device_id": "old-dev",
        "new_device_id": "dev1",
    }
    coordinator.async_shutdown.assert_awaited_once()
    coordinator.async_config_entry_first_refresh.assert_not_awaited()
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_setup_entry_rejects_entry_with_malformed_repair_marker(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed repair marker payloads should abort setup and avoid client creation.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _make_valid_setup_client()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        create_client,
    )

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            # malformed marker is missing new_device_id (must be string)
            REPAIR_MARKER_KEY: {"version": 1, "old_device_id": "old-dev"},
        },
        options={},
    )
    forward_entry_setups = AsyncMock(return_value=True)
    monkeypatch.setattr(
        ph_hass.config_entries,
        "async_forward_entry_setups",
        forward_entry_setups,
    )
    monkeypatch.setattr(ph_hass.config_entries, "async_reload", MagicMock())
    ph_hass.data.clear()

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    create_client.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("config_device_id", "entry_unique_id", "marker_device_id"),
    [
        pytest.param("dev1", "dev1", "dev2", id="config-mismatch"),
        pytest.param("dev2", "old-dev", "dev2", id="entry-mismatch"),
    ],
)
async def test_async_setup_entry_rejects_entry_when_marker_and_entry_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    config_device_id: str,
    entry_unique_id: str,
    marker_device_id: str,
) -> None:
    """Repair marker new-device ID must match both stored config and unique id.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        config_device_id (str): Identifier of the integration configuration device.
        entry_unique_id (str): Unique identifier assigned to the configuration entry.
        marker_device_id (str): Identifier of the migration marker device.
    """
    client = _make_valid_setup_client()
    client.get_device_unique_id = AsyncMock(return_value=config_device_id)
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        create_client,
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: config_device_id,
            REPAIR_MARKER_KEY: {
                "version": 1,
                "old_device_id": "old-dev",
                "new_device_id": marker_device_id,
            },
        },
        options={},
        unique_id=entry_unique_id,
    )
    forward_entry_setups = AsyncMock(return_value=True)
    monkeypatch.setattr(
        ph_hass.config_entries,
        "async_forward_entry_setups",
        forward_entry_setups,
    )
    monkeypatch.setattr(ph_hass.config_entries, "async_reload", MagicMock())
    ph_hass.data.clear()

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    forward_entry_setups.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_error", [HomeAssistantError("cleanup"), KeyError("cleanup")])
async def test_async_setup_entry_keeps_runtime_when_reconciliation_cleanup_raises(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    cleanup_error: HomeAssistantError | KeyError,
) -> None:
    """Reconciliation cleanup exceptions should keep runtime state and return False.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (HomeAssistant): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        cleanup_error (HomeAssistantError | KeyError): Registry cleanup failure injected by the scenario.
    """
    client = _make_valid_setup_client()
    create_client = MagicMock(return_value=client)
    monkeypatch.setattr(
        init_mod,
        "create_opnsense_client_from_config_entry",
        create_client,
    )
    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            REPAIR_MARKER_KEY: {
                "version": 1,
                "old_device_id": "old-dev",
                "new_device_id": "dev1",
            },
        },
        options={},
        unique_id="dev1",
    )

    reconciliation = MagicMock()
    reconciliation.marker = RepairMarker(
        version=1,
        old_device_id="old-dev",
        new_device_id="dev1",
    )
    reconciliation.require_platforms_complete = MagicMock(
        side_effect=RepairReconciliationError("platforms incomplete")
    )
    monkeypatch.setattr(init_mod, "RepairReconciliation", lambda *_args: reconciliation)
    monkeypatch.setattr(
        init_mod,
        "_cleanup_reconciliation_failure",
        AsyncMock(side_effect=cleanup_error),
    )
    forward_entry_setups = AsyncMock(return_value=True)
    monkeypatch.setattr(
        ph_hass.config_entries,
        "async_forward_entry_setups",
        forward_entry_setups,
    )
    monkeypatch.setattr(ph_hass.config_entries, "async_reload", MagicMock())
    ph_hass.data.clear()

    result = await init_mod.async_setup_entry(ph_hass, entry)

    assert result is False
    assert entry.runtime_data is not None
    assert entry.runtime_data.coordinator is coordinator
    assert entry.runtime_data.opnsense_client is client
    assert ph_hass.data[DOMAIN][entry.entry_id] is client
    coordinator.async_shutdown.assert_not_awaited()
    client.async_close.assert_not_awaited()


@pytest.mark.asyncio
async def test_async_setup_entry_registers_update_listener_after_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Update listener registration should happen after platform forwarding.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    call_order: list[str] = []

    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )

    coordinator = _make_setup_coordinator()
    monkeypatch.setattr(init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: coordinator)

    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    remove_listener = MagicMock()

    def _add_update_listener(listener: Any) -> MagicMock:
        """Record listener registration and return the removal callback.

        Args:
            listener (Any): Update listener registered on the config entry.

        Returns:
            MagicMock: Callback used to unregister the listener.
        """
        call_order.append("add_listener")
        return remove_listener

    def _async_on_unload(unregister: MagicMock) -> None:
        """Record when Home Assistant registers the unload callback.

        Args:
            unregister (MagicMock): Unload callback passed by the config entry.
        """
        call_order.append("async_on_unload")

    entry.add_update_listener = MagicMock(side_effect=_add_update_listener)
    entry.async_on_unload = MagicMock(side_effect=_async_on_unload)

    async def _forward_entry_setups(*_args: Any, **_kwargs: Any) -> bool:
        """Record platform forwarding and report success.

        Args:
            _args (Any): Additional positional arguments accepted by the test double.
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            bool: Always ``True`` for the test setup path.
        """
        call_order.append("forward")
        return True

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(side_effect=_forward_entry_setups)
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}

    res = await init_mod.async_setup_entry(hass, entry)

    assert res is True
    assert call_order.index("forward") < call_order.index("add_listener")
    entry.add_update_listener.assert_called_once_with(init_mod._async_update_listener)
    assert entry.async_on_unload.call_count == 2
    entry.async_on_unload.assert_any_call(remove_listener)
    remove_listener.assert_not_called()


@pytest.mark.asyncio
async def test_migrate_2_to_3_handles_identifier_collision(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """_migrate_2_to_3 continues when DeviceIdentifierCollisionError occurs while updating devices.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    # migration should continue if DeviceIdentifierCollisionError raised when updating device
    client = fake_client(device_id="newdev")()

    # fake device that will cause collision when updating
    dev = MagicMock()
    dev.id = "d1"
    dev.identifiers = {("opnsense", "old")}

    class DeviceRegistry:
        """Fake device registry that raises identifier collisions."""

        def __init__(self) -> None:
            """Provide a fake device registry object for the collision test."""

        def async_update_device(self, *a: object, **k: object) -> Never:
            # DeviceIdentifierCollisionError requires an existing_device argument
            """Raise the collision error expected by the registry migration test.

            Args:
                a (object): Additional positional arguments accepted by the test double.
                k (object): Additional keyword arguments accepted by the test double.

            Returns:
                Never: Never returns normally because the collision error is always raised.

            Raises:
                dr.DeviceIdentifierCollisionError: Always raised to simulate an identifier
                    collision.
            """
            raise dr.DeviceIdentifierCollisionError(dev.identifiers, MagicMock(id="other"))

    monkeypatch.setattr(dr, "async_get", lambda hass: DeviceRegistry())
    monkeypatch.setattr(
        dr, "async_entries_for_config_entry", lambda registry, config_entry_id: [dev]
    )
    monkeypatch.setattr(er, "async_get", lambda hass: MagicMock())
    monkeypatch.setattr(er, "async_entries_for_config_entry", lambda registry, config_entry_id: [])
    cfg = MagicMock()
    cfg.data = {
        CONF_URL: "http://1.2.3.4",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    cfg.version = 2
    cfg.entry_id = "e"
    cfg.unique_id = "old_unique"

    hass = MagicMock(spec=HomeAssistant)
    hass.data = {}
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    res = await _migrate_2_to_3(hass, cfg, client)
    assert res is True


@pytest.mark.asyncio
async def test_migrate_3_to_4_defers_without_updating_entities_when_later_filesystem_invalid(
    monkeypatch: pytest.MonkeyPatch, ph_hass: Any
) -> None:
    """A valid filesystem before a malformed filesystem should not partially migrate or bump version.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
    """
    client = MagicMock()
    client.get_telemetry = AsyncMock(
        return_value={
            "filesystems": [
                {"device": "/dev/sda1", "mountpoint": "/"},
                {"device": 7, "mountpoint": "/data"},
            ]
        }
    )

    migration_entry = MagicMock()
    migration_entry.entry_id = "entry"
    migration_entry.version = 3

    first_filesystem_entity = MagicMock(
        entity_id="sensor.router_telemetry_filesystems_slash_dev_slash_sda1",
        unique_id="router_telemetry_filesystems_slash_dev_slash_sda1",
    )
    second_filesystem_entity = MagicMock(
        entity_id="sensor.router_telemetry_filesystems_slash_dev_slash_sdb1",
        unique_id="router_telemetry_filesystems_slash_dev_slash_sdb1",
    )

    hass = ph_hass
    hass.config_entries = MagicMock()
    hass.config_entries.async_update_entry = MagicMock(return_value=True)

    entity_registry = MagicMock()
    entity_registry.async_entries_for_config_entry = lambda _registry, _config_entry_id: [
        first_filesystem_entity,
        second_filesystem_entity,
    ]
    entity_registry.async_update_entity = MagicMock()
    monkeypatch.setattr(er, "async_get", lambda _hass: entity_registry)
    monkeypatch.setattr(
        er,
        "async_entries_for_config_entry",
        entity_registry.async_entries_for_config_entry,
    )

    res = await _migrate_3_to_4(hass, migration_entry, client)

    assert res is False
    entity_registry.async_update_entity.assert_not_called()
    hass.config_entries.async_update_entry.assert_not_called()


def _query_stats_setup_entry(
    make_config_entry: Callable[..., MockConfigEntry], sync_unbound_stats: bool
) -> MockConfigEntry:
    """Create a setup entry with Query Stats sync set as given.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        sync_unbound_stats (bool): Whether Query Stats sync is enabled.

    Returns:
        MockConfigEntry: Entry ready for ``async_setup_entry``.
    """
    entry = make_config_entry(
        data={
            CONF_URL: "http://1.2.3.4",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_UNBOUND_STATS: sync_unbound_stats,
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False},
    )
    entry.add_update_listener = MagicMock(return_value=MagicMock())
    entry.async_on_unload = MagicMock(return_value=None)
    return entry


@pytest.mark.asyncio
@pytest.mark.parametrize("sync_unbound_stats", [True, False], ids=["on", "off"])
async def test_async_setup_entry_creates_query_stats_coordinator_when_synced(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    query_stats_coordinators: list[MagicMock],
    sync_unbound_stats: bool,
) -> None:
    """Setup creates and refreshes the Query Stats coordinator before platforms only when synced.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        query_stats_coordinators (list[MagicMock]): Query Stats coordinators created by setup.
        sync_unbound_stats (bool): Whether Query Stats sync is enabled.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: _make_setup_coordinator()
    )
    entry = _query_stats_setup_entry(make_config_entry, sync_unbound_stats)
    refreshed_before_forward: list[bool] = []

    async def _forward_entry_setups(*_args: Any, **_kwargs: Any) -> bool:
        """Record whether the Query Stats coordinator refreshed before forwarding.

        Args:
            _args (Any): Additional positional arguments accepted by the test double.
            _kwargs (Any): Additional keyword arguments accepted by the test double.

        Returns:
            bool: Always ``True`` for the test setup path.
        """
        refreshed_before_forward.extend(
            bool(created.async_refresh.await_count) for created in query_stats_coordinators
        )
        return True

    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(side_effect=_forward_entry_setups)
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}

    assert await init_mod.async_setup_entry(hass, entry) is True

    if sync_unbound_stats:
        assert len(query_stats_coordinators) == 1
        created = query_stats_coordinators[0]
        assert created.config_entry is entry
        assert created.client is client
        assert created.main_coordinator is entry.runtime_data.coordinator
        assert entry.runtime_data.query_stats_coordinator is created
        assert refreshed_before_forward == [True]
    else:
        assert query_stats_coordinators == []
        assert entry.runtime_data.query_stats_coordinator is None


@pytest.mark.asyncio
async def test_async_setup_entry_shuts_down_query_stats_coordinator_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    query_stats_coordinators: list[MagicMock],
) -> None:
    """A failed setup shuts down the Query Stats coordinator it created.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        ph_hass (Any): Patched Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        query_stats_coordinators (list[MagicMock]): Query Stats coordinators created by setup.
    """
    client = _make_valid_setup_client()
    monkeypatch.setattr(
        init_mod, "create_opnsense_client_from_config_entry", lambda **_kwargs: client
    )
    monkeypatch.setattr(
        init_mod, "OPNsenseDataUpdateCoordinator", lambda **_kwargs: _make_setup_coordinator()
    )
    entry = _query_stats_setup_entry(make_config_entry, True)
    hass = ph_hass
    hass.config_entries.async_forward_entry_setups = AsyncMock(
        side_effect=RuntimeError("platform forwarding failed")
    )
    hass.config_entries.async_reload = MagicMock()
    hass.data = {}

    with pytest.raises(RuntimeError, match="platform forwarding failed"):
        await init_mod.async_setup_entry(hass, entry)

    query_stats_coordinators[0].async_shutdown.assert_awaited_once()
    assert entry.runtime_data is None
