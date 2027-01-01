"""These tests import the integration code via relative imports and assert behavior across sensor variants using a synthesized coordinator state."""

from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Never, cast
from unittest.mock import MagicMock

from aiopnsense import Access, AccessDict, OPNsenseClient
from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, UnitOfDataRate, UnitOfInformation, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util import slugify
import pytest

from custom_components.opnsense import sensor as sensor_module
from custom_components.opnsense.const import (
    CONF_DEVICE_UNIQUE_ID,
    CONF_SYNC_CARP,
    CONF_SYNC_CERTIFICATES,
    CONF_SYNC_DHCP_LEASES,
    CONF_SYNC_GATEWAYS,
    CONF_SYNC_INTERFACES,
    CONF_SYNC_LIVE_TRAFFIC,
    CONF_SYNC_NUT,
    CONF_SYNC_SMART,
    CONF_SYNC_SPEEDTEST,
    CONF_SYNC_TELEMETRY,
    CONF_SYNC_UNBOUND_STATS,
    CONF_SYNC_VNSTAT,
    CONF_SYNC_VPN,
    COORDINATOR,
    DOMAIN,
    GRANULAR_SYNC_ITEMS,
    OPNSENSE_CLIENT,
)
from custom_components.opnsense.coordinator import OPNsenseDataUpdateCoordinator
from custom_components.opnsense.query_stats_coordinator import OPNsenseQueryStatsCoordinator
from custom_components.opnsense.repair_reconciliation import RepairMarker, RepairReconciliation
from custom_components.opnsense.sensor import (
    OPNsenseCarpActiveResponderSensor,
    OPNsenseCarpInterfaceSensor,
    OPNsenseCarpStatusSensor,
    OPNsenseCarpVipSensor,
    OPNsenseDHCPLeasesSensor,
    OPNsenseFilesystemSensor,
    OPNsenseGatewaySensor,
    OPNsenseInterfaceSensor,
    OPNsenseNUTSensor,
    OPNsenseSmartSensor,
    OPNsenseSpeedtestSensor,
    OPNsenseStaticKeySensor,
    OPNsenseTempSensor,
    OPNsenseVnstatSensor,
    OPNsenseVPNSensor,
    async_setup_entry,
    normalize_filesystem_mountpoint,
    slugify_filesystem_mountpoint,
)
from custom_components.opnsense.traffic_coordinator import OPNsenseLiveTrafficCoordinator
from tests.common import MockConfigEntry
from tests.utilities import stub_async_write_ha_state


@pytest.mark.asyncio
async def test_wireguard_sensor_identity_and_state_survive_access_changes(
    hass: HomeAssistant, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Keep each WireGuard Server's sensor IDs and state when the access level changes.

    The two Servers share a public key and differ only by interface.

    Args:
        hass (HomeAssistant): Home Assistant instance for the coordinator.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
    """
    entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "AA:BB",
            **{option: option == CONF_SYNC_VPN for option in GRANULAR_SYNC_ITEMS},
        }
    )
    client = MagicMock(spec=OPNsenseClient)
    client.get_device_unique_id.return_value = "AA:BB"
    client.get_openvpn.return_value = {"servers": {}, "clients": {}}
    client.get_ipsec.return_value = {"connections": {}, "children": {}}
    coordinator = OPNsenseDataUpdateCoordinator(
        hass, client, "Firewall", timedelta(seconds=60), "AA:BB", entry
    )
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    setattr(entry.runtime_data, OPNSENSE_CLIENT, client)
    key_hash = "0123456789abcdef"
    uuid = "aa12bc34-1234-4321-9876-abcdef012345"
    server = {"name": "Office", "key_hash": key_hash, "interface": "wg0"}
    branch = {"name": "Branch", "key_hash": key_hash, "interface": "wg1", "status": "up"}
    branch_uuid = "bb12bc34-1234-4321-9876-abcdef012345"
    client.get_wireguard.return_value = AccessDict(
        {
            "servers": {
                uuid: {**server, "uuid": uuid, "enabled": True, "status": "up"},
                branch_uuid: {**branch, "uuid": branch_uuid, "enabled": True},
                "00000000-0000-0000-0000-000000000000": {"name": "Keyless", "key_hash": None},
            },
            "clients": {},
        },
        access=Access.CONFIGURATION,
    )
    added = MagicMock()
    await coordinator.async_refresh()
    await async_setup_entry(hass, entry, added)
    prefix = "aa_bb_wireguard_servers_0123456789abcdef"
    configured_sensors = added.call_args.args[0]
    assert len(configured_sensors) == 12
    by_id = {entity.unique_id: entity for entity in configured_sensors}
    status_sensors = [by_id[f"{prefix}_wg0_status"], by_id[f"{prefix}_wg1_status"]]
    for index, status_sensor in enumerate(status_sensors):
        status_sensor.hass = hass
        status_sensor.entity_id = f"sensor.wireguard_{index}"
        stub_async_write_ha_state(status_sensor)
        await status_sensor.async_added_to_hass()
    assert [sensor.native_value for sensor in status_sensors] == ["up", "up"]

    client.get_wireguard.return_value = AccessDict(
        {
            "servers": {
                f"wg0:{key_hash}": {**server, "uuid": None, "status": "down"},
                f"wg1:{key_hash}": {**branch, "uuid": None},
            },
            "clients": {},
        },
        access=Access.STATUS,
    )
    await coordinator.async_refresh()
    assert all(sensor.available for sensor in status_sensors)
    assert [sensor.native_value for sensor in status_sensors] == ["down", "up"]
    await async_setup_entry(hass, entry, added)
    assert {entity.unique_id for entity in added.call_args.args[0]} == set(by_id)
    for status_sensor in status_sensors:
        await status_sensor.async_internal_will_remove_from_hass()


@pytest.mark.asyncio
async def test_wireguard_clients_sharing_a_key_keep_their_own_sensors(
    hass: HomeAssistant, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Give each Client that shares a public key sensors that never read another Client.

    Args:
        hass (HomeAssistant): Home Assistant instance for the coordinator.
        make_config_entry (Callable[..., MockConfigEntry]): Config entry factory.
    """
    entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "AA:BB",
            **{option: option == CONF_SYNC_VPN for option in GRANULAR_SYNC_ITEMS},
        }
    )
    client = MagicMock(spec=OPNsenseClient)
    client.get_device_unique_id.return_value = "AA:BB"
    client.get_openvpn.return_value = {"servers": {}, "clients": {}}
    client.get_ipsec.return_value = {"connections": {}, "children": {}}
    coordinator = OPNsenseDataUpdateCoordinator(
        hass, client, "Firewall", timedelta(seconds=60), "AA:BB", entry
    )
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    setattr(entry.runtime_data, OPNSENSE_CLIENT, client)
    key_hash = "0123456789abcdef"
    office_uuid = "aa12bc34-1234-4321-9876-abcdef012345"
    branch_uuid = "bb12bc34-1234-4321-9876-abcdef012345"

    def wireguard(access: Access, **rows: tuple[str, int, bool]) -> AccessDict[str, Any]:
        """Build a WireGuard result whose Clients share one public key.

        Args:
            access (Access): Access level the result reports.
            **rows (tuple[str, int, bool]): Inventory key, received bytes and enabled state.

        Returns:
            AccessDict[str, Any]: WireGuard result for the client mock.
        """
        clients = {
            inventory_key: {
                "name": name,
                "key_hash": key_hash,
                "total_bytes_recv": received,
                "enabled": enabled,
            }
            for name, (inventory_key, received, enabled) in rows.items()
        }
        return AccessDict({"servers": {}, "clients": clients}, access=access)

    async def received_sensors() -> dict[str, OPNsenseVPNSensor]:
        """Set up the sensor platform and attach its received-bytes sensors.

        Returns:
            dict[str, OPNsenseVPNSensor]: Received-bytes sensors keyed by unique ID.
        """
        added = MagicMock()
        await async_setup_entry(hass, entry, added)
        sensors = {
            entity.unique_id: entity
            for entity in added.call_args.args[0]
            if entity.unique_id.endswith("_total_bytes_recv")
        }
        for index, entity in enumerate(sensors.values()):
            entity.hass = hass
            entity.entity_id = f"sensor.wireguard_{index}"
            stub_async_write_ha_state(entity)
            await entity.async_added_to_hass()
        return sensors

    client.get_wireguard.return_value = wireguard(
        Access.CONFIGURATION, Office=(office_uuid, 1_000, True)
    )
    await coordinator.async_refresh()
    prefix = "aa_bb_wireguard_clients_0123456789abcdef"
    sole = (await received_sensors())[f"{prefix}_total_bytes_recv"]
    assert sole.native_value == 1_000

    client.get_wireguard.return_value = wireguard(
        Access.CONFIGURATION,
        Office=(office_uuid, 1_000, True),
        Branch=(branch_uuid, 4_000, True),
    )
    await coordinator.async_refresh()
    assert not sole.available
    shared = await received_sensors()
    office = shared[f"{prefix}_{slugify(office_uuid)}_total_bytes_recv"]
    branch = shared[f"{prefix}_{slugify(branch_uuid)}_total_bytes_recv"]
    assert len(shared) == 2
    assert (office.native_value, branch.native_value) == (1_000, 4_000)
    assert office.name == "Wireguard Client Office total_bytes_recv"

    client.get_wireguard.return_value = wireguard(
        Access.CONFIGURATION,
        Office=(office_uuid, 0, False),
        Branch=(branch_uuid, 5_000, True),
    )
    await coordinator.async_refresh()
    assert not office.available
    assert branch.native_value == 5_000

    client.get_wireguard.return_value = wireguard(Access.STATUS, Office=(key_hash, 9_000, True))
    await coordinator.async_refresh()
    assert not office.available
    assert not branch.available
    assert sole.native_value == 9_000
    for entity in (sole, office, branch):
        await entity.async_internal_will_remove_from_hass()


@pytest.mark.parametrize("access", list(Access))
@pytest.mark.asyncio
async def test_dhcp_repair_preserves_missing_interface_only_with_status_access(
    hass: HomeAssistant,
    entity_registry: er.EntityRegistry,
    access: Access,
) -> None:
    """Reconcile registered DHCP sensors using a live coordinator refresh and sensor setup.

    Args:
        hass (HomeAssistant): Home Assistant instance used for setup.
        entity_registry (er.EntityRegistry): Registry containing the pre-repair sensors.
        access (Access): Access level reported with the DHCP lease data.
    """
    leases = AccessDict({"lease_interfaces": {"lan": "LAN"}, "leases": {"lan": []}}, access=access)
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={
            CONF_DEVICE_UNIQUE_ID: "new_id",
            **{option: option == CONF_SYNC_DHCP_LEASES for option in GRANULAR_SYNC_ITEMS},
        },
    )
    entry.add_to_hass(hass)
    client = MagicMock(spec=OPNsenseClient)
    client.get_device_unique_id.return_value = "new_id"
    client.get_dhcp_leases.return_value = leases
    coordinator = OPNsenseDataUpdateCoordinator(
        hass, client, "Firewall", timedelta(seconds=60), "new_id", entry
    )
    reconciliation = RepairReconciliation(hass, entry, RepairMarker(1, "old_id", "new_id"))
    entry.runtime_data = SimpleNamespace(
        **{COORDINATOR: coordinator}, repair_reconciliation=reconciliation
    )
    registered = {
        key: entity_registry.async_get_or_create(
            "sensor", DOMAIN, f"old_id_{key}", config_entry=entry
        ).entity_id
        for key in ("dhcp_leases_lan", "dhcp_leases_guest", "interface_guest_status")
    }
    created: list[Entity] = []
    add_entities = MagicMock(side_effect=created.extend)

    await coordinator.async_refresh()
    reconciliation.prepare()
    await async_setup_entry(hass, entry, add_entities)
    reconciliation.require_platforms_complete(("sensor",))
    reconciliation.finalize()

    assert {entity.unique_id for entity in created} == {
        "new_id_dhcp_leases_lan",
        "new_id_dhcp_leases_all",
    }
    assert entity_registry.async_get(registered["dhcp_leases_lan"]) is not None
    guest = entity_registry.async_get(registered["dhcp_leases_guest"])
    if access is Access.STATUS:
        assert guest is not None
        assert guest.unique_id == "new_id_dhcp_leases_guest"
    else:
        assert guest is None
    assert entity_registry.async_get(registered["interface_guest_status"]) is None


@pytest.mark.asyncio
async def test_async_setup_entry_invalid_state(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should do nothing when coordinator.data is invalid.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = None
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    called = False

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            entities (Iterable[Any]): Entities provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        nonlocal called
        called = True

    await async_setup_entry(MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities))
    assert called is False


@pytest.mark.asyncio
async def test_carp_entry_setup_has_exact_read_only_vip_inventory(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP entries should expose only the responder, summary, and VIP sensors.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry(
        data={"entry_type": "carp"},
        entry_id="carp-entry",
        title="CARP VIP",
    )
    state: dict[str, Any] = {
        "system_info": {"name": "node-a"},
        "carp": {
            "interfaces": [
                {"vhid": 1, "subnet": "192.0.2.1", "interface": "igc0", "status": "BACKUP"},
                {
                    "vhid": "2",
                    "subnet": "198.51.100.1",
                    "interface": "igc1",
                    "status": "MASTER",
                },
            ],
            "status_summary": {"state": "healthy"},
        },
    }
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Collect entities created by the sensor platform.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))

    keys = {entity.entity_description.key for entity in created}
    expected_keys = {
        "carp.active_responder",
        "carp.status_summary",
        sensor_module._build_carp_vip_sensor_key("1", "192.0.2.1"),
        sensor_module._build_carp_vip_sensor_key("2", "198.51.100.1"),
    }
    expected_unique_ids = {slugify(f"{entry.entry_id}_{key}") for key in expected_keys}
    assert keys == expected_keys
    assert {entity.unique_id for entity in created} == expected_unique_ids
    descriptions = {entity.entity_description.key: entity.entity_description for entity in created}
    assert descriptions["carp.active_responder"].translation_key == "carp_active_responder"
    assert descriptions["carp.status_summary"].translation_key == "carp_status_summary"
    vip_descriptions = [
        description for key, description in descriptions.items() if key.startswith("carp.vip.")
    ]
    assert {description.translation_key for description in vip_descriptions} == {"carp_vip"}
    assert all(
        set(description.translation_placeholders or {}) == {"subnet", "vhid"}
        for description in vip_descriptions
    )
    assert all(
        entity.entity_description.entity_registry_enabled_default is False
        for entity in created
        if entity.entity_description.key.startswith("carp.vip.")
    )
    assert isinstance(
        next(
            entity for entity in created if entity.entity_description.key == "carp.active_responder"
        ),
        OPNsenseCarpActiveResponderSensor,
    )
    assert all(
        isinstance(entity, OPNsenseCarpVipSensor)
        for entity in created
        if entity.entity_description.key.startswith("carp.vip.")
    )
    assert all(entity.entity_description.key.startswith("carp.") for entity in created)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("entry_data", "expected_translation_key"),
    [
        ({}, None),
        ({"entry_type": "carp"}, "carp_status_summary"),
    ],
)
async def test_carp_status_description_preserves_entry_mode_naming(
    entry_data: dict[str, Any],
    expected_translation_key: str | None,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP status should keep legacy device naming and translated CARP naming.

    Args:
        entry_data (dict[str, Any]): Config-entry data used for this scenario.
        expected_translation_key (str | None): Expected translation key exposed by the entity.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry(data=entry_data)
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {"carp": {"status_summary": {"state": "healthy"}}}

    entities = await sensor_module._compile_carp_status_sensor(entry, coordinator, coordinator.data)

    assert len(entities) == 1
    sensor = entities[0]
    assert sensor.entity_description.translation_key == expected_translation_key
    if expected_translation_key is None:
        assert sensor.name == "CARP Status"


@pytest.mark.asyncio
async def test_carp_entry_failover_keeps_vip_identity_and_updates_responder(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP failover should update the responder while retaining each VIP entity.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry(
        data={"entry_type": "carp"},
        entry_id="carp-entry",
        title="CARP VIP",
    )
    state: dict[str, Any] = {
        "system_info": {"name": "node-a"},
        "carp": {
            "interfaces": [
                {
                    "vhid": 1,
                    "subnet": "192.0.2.1",
                    "interface": "igc0",
                    "status": "BACKUP",
                    "advskew": 100,
                    "advbase": 1,
                    "subnet_bits": 24,
                    "descr": "Primary VIP",
                    "mode": "carp",
                }
            ],
            "status_summary": {"state": "healthy"},
        },
    }
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Collect entities created by the sensor platform.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    responder = next(
        entity for entity in created if entity.entity_description.key == "carp.active_responder"
    )
    vip = next(
        entity for entity in created if entity.entity_description.key.startswith("carp.vip.")
    )
    initial_unique_id = vip.unique_id
    for entity in (responder, vip):
        entity.hass = MagicMock()
        object.__setattr__(entity, "async_write_ha_state", lambda: None)
        entity._handle_coordinator_update()

    assert responder.native_value == "node-a"
    assert responder.extra_state_attributes == {}
    assert vip.available is True
    assert vip.native_value == "BACKUP"
    assert vip.icon == "mdi:backup-restore"

    state["system_info"]["name"] = "node-b"
    state["carp"]["interfaces"][0]["interface"] = "ix0"
    state["carp"]["interfaces"][0]["status"] = "MASTER"
    responder._handle_coordinator_update()
    vip._handle_coordinator_update()

    assert responder.native_value == "node-b"
    assert vip.available is True
    assert vip.native_value == "MASTER"
    assert vip.icon == "mdi:check-network"
    assert vip.unique_id == initial_unique_id
    assert vip.extra_state_attributes is not None
    assert vip.extra_state_attributes == {
        "interface": "ix0",
        "vhid": 1,
        "advskew": 100,
        "advbase": 1,
        "subnet_bits": 24,
        "subnet": "192.0.2.1",
        "descr": "Primary VIP",
        "mode": "carp",
    }


@pytest.mark.parametrize(
    "unavailable_scenario",
    ["malformed_key", "disappeared_vip", "missing_status"],
)
def test_carp_vip_sensor_clears_attributes_when_becoming_unavailable(
    unavailable_scenario: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """A CARP VIP should not retain attributes after its payload becomes unusable.

    Args:
        unavailable_scenario (str): Coordinator-data variant that should make the entity unavailable.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry(data={"entry_type": "carp"}, entry_id="carp-entry")
    interface = {
        "vhid": 1,
        "subnet": "192.0.2.1",
        "interface": "igc0",
        "status": "MASTER",
    }
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {"carp": {"interfaces": [interface]}}
    description = MagicMock(spec=SensorEntityDescription)
    description.key = sensor_module._build_carp_vip_sensor_key("1", "192.0.2.1")
    description.name = "CARP VIP 192.0.2.1 (VHID 1)"
    description.translation_key = "carp_vip"
    sensor = OPNsenseCarpVipSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=description,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_vip"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()
    assert sensor.available is True
    assert sensor.extra_state_attributes == {
        "interface": "igc0",
        "vhid": 1,
        "subnet": "192.0.2.1",
    }

    if unavailable_scenario == "malformed_key":
        description.key = "carp.vip.invalid"
    elif unavailable_scenario == "disappeared_vip":
        coordinator.data["carp"]["interfaces"] = []
    else:
        interface.pop("status")

    sensor._handle_coordinator_update()

    assert sensor.available is False
    assert sensor.extra_state_attributes == {}


@pytest.mark.parametrize("system_info", [{}, {"name": None}, {"name": ""}, {"name": "  "}])
def test_carp_active_responder_unavailable_without_name(
    system_info: dict[str, Any],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """The active responder sensor should fail closed for missing or blank names.

    Args:
        system_info (dict[str, Any]): System metadata used to construct entity device information.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry(data={"entry_type": "carp"}, entry_id="carp-entry")
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {"system_info": system_info}
    sensor = OPNsenseCarpActiveResponderSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=SensorEntityDescription(
            key="carp.active_responder",
            name="Active CARP Responder",
            translation_key="carp_active_responder",
        ),
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_active_responder_unavailable"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False
    assert sensor.extra_state_attributes == {}


def test_carp_active_responder_unavailable_without_system_info(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """The active responder should fail closed when system information is absent.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {}
    sensor = OPNsenseCarpActiveResponderSensor(
        config_entry=make_config_entry(data={"entry_type": "carp"}),
        coordinator=coordinator,
        entity_description=SensorEntityDescription(key="carp.active_responder"),
    )
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False
    assert sensor.extra_state_attributes == {}


def test_carp_value_normalization_handles_empty_and_conversion_errors() -> None:
    """CARP normalization should return blanks for absent or unconvertible values."""

    class UnconvertibleValue:
        """Value whose string conversion fails."""

        def __str__(self) -> str:
            """Raise a representative conversion error.

            Returns:
                str: No value because conversion always raises.

            Raises:
                ValueError: Always raised to simulate a failed string conversion.
            """
            raise ValueError

    assert sensor_module._normalize_carp_value(None) == ""
    assert sensor_module._normalize_carp_value(UnconvertibleValue()) == ""


@pytest.mark.parametrize(
    ("subnet", "expected"),
    [("  ", ""), ("not an ip", "not_an_ip")],
)
def test_carp_vip_subnet_normalization_fallbacks(subnet: str, expected: str) -> None:
    """CARP subnet normalization should handle blanks and non-IP identifiers.

    Args:
        subnet (str): Subnet value exercised by the tracker scenario.
        expected (str): Expected result asserted for the parameterized case.
    """
    assert sensor_module._normalize_carp_vip_subnet(subnet) == expected


@pytest.mark.parametrize("key", ["carp.vip..192_0_2_1", "carp.vip.1."])
def test_parse_carp_vip_sensor_key_rejects_blank_components(key: str) -> None:
    """CARP VIP keys with blank identity components should be rejected.

    Args:
        key (str): Entity or payload key exercised by the parameterized case.
    """
    assert sensor_module._parse_carp_vip_sensor_key(key) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state",
    [[], {"carp": {"interfaces": "invalid"}}],
)
async def test_compile_carp_vip_sensors_rejects_malformed_containers(
    state: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP VIP compilation should reject malformed state and interface containers.

    Args:
        state (Any): Coordinator payload used for this test scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    assert (
        await sensor_module._compile_carp_vip_sensors(make_config_entry(), coordinator, state) == []
    )


@pytest.mark.asyncio
async def test_compile_carp_vip_sensors_skips_bad_rows_and_duplicates(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP VIP compilation should skip malformed, incomplete, and duplicate rows.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    valid = {"vhid": "1", "subnet": "192.0.2.1", "status": "MASTER"}
    state = {
        "carp": {"interfaces": ["invalid", {"vhid": ""}, {"subnet": "192.0.2.1"}, valid, valid]}
    }
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_carp_vip_sensors(
        make_config_entry(), coordinator, state
    )

    assert len(entities) == 1


def test_carp_vip_sensor_skips_malformed_and_nonmatching_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP VIP updates should ignore unusable rows and fail closed without a match.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "carp": {
            "interfaces": [
                "invalid",
                {"vhid": "", "subnet": "192.0.2.1"},
                {"vhid": "2", "subnet": "192.0.2.2", "status": "MASTER"},
            ]
        }
    }
    sensor = OPNsenseCarpVipSensor(
        config_entry=make_config_entry(data={"entry_type": "carp"}),
        coordinator=coordinator,
        entity_description=SensorEntityDescription(key="carp.vip.1.192_0_2_1"),
    )
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


def test_carp_vip_sensor_non_string_status_uses_failure_icon(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP VIP sensors should use the failure icon for non-string states.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = OPNsenseCarpVipSensor(
        config_entry=make_config_entry(data={"entry_type": "carp"}),
        coordinator=MagicMock(spec=OPNsenseDataUpdateCoordinator),
        entity_description=SensorEntityDescription(key="carp.vip.1.192_0_2_1"),
    )
    sensor._attr_native_value = 1

    assert sensor.icon == "mdi:close-network-outline"


@pytest.mark.asyncio
async def test_static_key_sensor_cpu_and_boot_and_certificates(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Static key sensors should expose CPU, boot time, and certificate counts.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "telemetry": {
            "cpu": {"usage_1": 10, "usage_2": 20, "usage_total": 30},
            "system": {"boottime": 1609459200},
        },
        "certificates": {"a": 1, "b": 2},
    }

    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "telemetry.cpu.usage_total"
    desc.name = "CPU Total"
    s_cpu = OPNsenseStaticKeySensor(
        config_entry=entry, coordinator=coordinator, entity_description=desc
    )
    s_cpu.hass = MagicMock()
    s_cpu.entity_id = "sensor.cpu_total"
    object.__setattr__(s_cpu, "async_write_ha_state", lambda: None)
    s_cpu._handle_coordinator_update()
    assert s_cpu.available is True
    assert s_cpu.native_value == 30
    attrs = s_cpu.extra_state_attributes
    assert attrs is not None
    assert attrs.get("1") == "10%"
    assert attrs.get("2") == "20%"


@pytest.mark.asyncio
async def test_compile_gateway_sensors_creates_disabled_address_sensor(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway address sensors should be created and disabled by default.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "gateways": {
            "wan": {
                "name": "WAN Gateway",
                "address": "203.0.113.1",
                "delay": "15ms",
                "stddev": "1ms",
                "loss": "0%",
                "status": "online",
            }
        }
    }

    entities = await sensor_module._compile_gateway_sensors(entry, coordinator, coordinator.data)
    address_sensor = next(
        entity for entity in entities if entity.entity_description.key == "gateway.wan.address"
    )

    assert isinstance(address_sensor, OPNsenseGatewaySensor)
    assert address_sensor.entity_description.name == "Gateway WAN Gateway address"
    assert address_sensor.entity_description.icon == "mdi:ip-network"
    assert address_sensor.entity_description.state_class is None
    assert address_sensor.entity_description.entity_registry_enabled_default is False


async def test_compile_gateway_sensors_keeps_gateway_id_in_entity_key(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway display name should not be used as the entity key.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry({"device_unique_id": "router-id"})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "gateways": {
            "wan": {
                "name": "WAN_GW",
                "address": "203.0.113.1",
                "delay": "15ms",
                "stddev": "1ms",
                "loss": "0%",
                "status": "online",
            }
        }
    }

    entities = await sensor_module._compile_gateway_sensors(entry, coordinator, coordinator.data)
    address_entity = next(
        entity for entity in entities if entity.entity_description.key == "gateway.wan.address"
    )
    status_entity = next(
        entity for entity in entities if entity.entity_description.key == "gateway.wan.status"
    )
    assert address_entity.entity_description.name == "Gateway WAN_GW address"
    assert address_entity._attr_unique_id == slugify(
        f"{entry.data['device_unique_id']}_gateway.WAN_GW.address"
    )
    assert status_entity._attr_unique_id == slugify(
        f"{entry.data['device_unique_id']}_gateway.WAN_GW.status"
    )


@pytest.mark.parametrize(
    ("coord_data", "desc_subnet"),
    [
        (None, "some"),
        ({"carp": {"interfaces": [{"subnet": "10.0.0.5", "status": "MASTER"}]}}, "192.168.1.10"),
        ({"carp": {"interfaces": [{"subnet": "1.2.3.4", "interface": "lan0"}]}}, "1.2.3.4"),
    ],
)
def test_carp_sensor_unavailable_variants(
    coord_data: Any, desc_subnet: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Parameterised unavailable variants for CARP sensor.

    Args:
        coord_data (Any): Coordinator payload used for this test scenario.
        desc_subnet (Any): Subnet embedded in the entity description.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = f"carp.interface.lan0.{slugify(desc_subnet)}"
    desc.name = "CARP"

    s = OPNsenseCarpInterfaceSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.carp_unavailable"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize(
    ("desc_key", "cls"),
    [
        ("carp.interface.some.some", OPNsenseCarpInterfaceSensor),
        ("carp.status_summary", OPNsenseCarpStatusSensor),
        ("gateway.gw1.status", OPNsenseGatewaySensor),
        ("interface.lan.status", OPNsenseInterfaceSensor),
        ("telemetry.temps.sensor1", OPNsenseTempSensor),
        ("openvpn.servers.uuid1.status", OPNsenseVPNSensor),
        ("dhcp_leases.all", OPNsenseDHCPLeasesSensor),
    ],
)
def test_sensors_unavailable_on_non_mapping_state(
    desc_key: Any, cls: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Sensors should mark themselves unavailable when coordinator.data is not a mapping.

    Args:
        desc_key (Any): Entity description key selected for the scenario.
        cls (Any): Entity class expected to handle the selected description.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = []
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = desc_key
    desc.name = "NonMappingState"

    s = cls(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.unavailable"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize(
    ("coord_data", "desc_key"),
    [
        ([], "vnstat.igc0.vnstat_today"),
        ({"vnstat": {"interfaces": {"igc0": {"metrics": {}}}}}, "vnstat.igc0"),
        (
            {"vnstat": {"interfaces": {"igc0": {"metrics": {"vnstat_today": []}}}}},
            "vnstat.igc0.vnstat_today",
        ),
        (
            {
                "vnstat": {
                    "interfaces": {"igc0": {"metrics": {"vnstat_today": {"total_bytes": "100"}}}}
                }
            },
            "vnstat.igc0.vnstat_today",
        ),
    ],
    ids=["state-not-mapping", "invalid-key", "metric-not-mapping", "total-not-int"],
)
def test_vnstat_sensor_fails_closed_for_malformed_payloads(
    coord_data: Any,
    desc_key: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Vnstat sensors should become unavailable for malformed payload shapes.

    Args:
        coord_data (Any): Coordinator payload used for this test scenario.
        desc_key (str): Entity description key selected for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data

    desc = MagicMock()
    desc.key = desc_key
    desc.name = "Vnstat Malformed"

    sensor = OPNsenseVnstatSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.vnstat_malformed"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


def test_vnstat_sensor_handles_interface_name_with_dot(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VnStat sensors should read metrics for interface names containing dots.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "vnstat": {
            "interfaces": {
                "vlan0.362": {
                    "metrics": {
                        "vnstat_today": {
                            "total_bytes": 1500,
                            "rx_bytes": 1000,
                            "tx_bytes": 500,
                        }
                    }
                }
            }
        }
    }
    desc = sensor_module._build_vnstat_sensor_description(
        "vlan0.362",
        "WAN",
        "vnstat_today",
        {
            "icon": "mdi:calendar-today",
            "state_class": SensorStateClass.TOTAL_INCREASING,
        },
    )
    sensor = OPNsenseVnstatSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.vnstat_vlan0_362_today"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 1500
    assert sensor.extra_state_attributes == {
        "interface": "vlan0.362",
        "rx_bytes": 1000,
        "tx_bytes": 500,
    }


@pytest.mark.parametrize(
    ("prop_name", "input_value", "expected_available", "expected_value", "expect_down_icon"),
    [
        ("status", "online", True, "online", False),
        ("status", "", False, None, True),
        ("delay", "15ms", True, 15.0, False),
        ("stddev", "1ms", True, 1.0, False),
        ("loss", "0%", True, 0.0, False),
        ("delay", "not_a_float", False, None, True),
        ("loss", "oops", False, None, True),
        ("stddev", "12.34.56", False, None, True),
        ("loss", "", False, None, True),
        ("delay", 12, True, 12, False),
        ("address", "203.0.113.1", True, "203.0.113.1", False),
    ],
)
def test_gateway_sensor_value_parsing(
    prop_name: Any,
    input_value: Any,
    expected_available: bool,
    expected_value: Any,
    expect_down_icon: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parameterized checks for gateway value parsing and availability.

    Args:
        prop_name (Any): Entity property inspected by the test.
        input_value (Any): Raw value passed through the formatting helper.
        expected_available (bool): Expected entity availability for the scenario.
        expected_value (Any): Expected entity value asserted by the test.
        expect_down_icon (Any): Expected icon for a down-state entity.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    gw = {"name": "gw1", prop_name: input_value}
    state = {"gateways": {"gw1": gw}}

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state

    desc = MagicMock()
    desc.key = f"gateway.gw1.{prop_name}"
    desc.name = "Gateway Test"

    s = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.gw_test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is expected_available
    if expected_available:
        if isinstance(expected_value, float):
            assert isinstance(s.native_value, str | int | float)
            assert float(s.native_value) == pytest.approx(expected_value)
        else:
            assert s.native_value == expected_value
    else:
        assert s.native_value == expected_value
        if prop_name == "status":
            if expect_down_icon:
                assert s.icon == "mdi:close-network-outline"
            else:
                assert s.icon != "mdi:close-network-outline"


def test_gateway_sensor_resolves_display_name_when_mapping_key_differs(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway sensor should resolve payload when description key uses display name.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "gateways": {
            "wan_primary": {"name": "WAN Gateway", "status": "online"},
        }
    }

    desc = MagicMock()
    desc.key = "gateway.WAN Gateway.status"
    desc.name = "Gateway WAN Gateway status"

    s = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.wan_gateway_status"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is True
    assert s.native_value == "online"
    assert s.icon != "mdi:close-network-outline"


@pytest.mark.parametrize(
    ("gateway_key", "gateway_name", "expected_display_name"),
    [
        ("gw1", " WAN Gateway ", "WAN Gateway"),
        ("gw2", 42, "42"),
    ],
    ids=["whitespace-padded-name", "scalar-name"],
)
@pytest.mark.asyncio
async def test_gateway_compile_and_lookup_normalizes_display_name(
    make_config_entry: Callable[..., MockConfigEntry],
    gateway_key: str,
    gateway_name: Any,
    expected_display_name: str,
) -> None:
    """Compile and lookup should agree on normalized gateway display names.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        gateway_key (str): Gateway identifier selected from coordinator data.
        gateway_name (Any): Gateway display-name value supplied by the coordinator.
        expected_display_name (str): Expected human-readable entity name.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "gateways": {
            gateway_key: {"name": gateway_name, "status": "online"},
        }
    }

    entities = await sensor_module._compile_gateway_sensors(entry, coord, coord.data)
    expected_key = f"gateway.{gateway_key}.status"
    s = next(entity for entity in entities if entity.entity_description.key == expected_key)

    assert isinstance(s, OPNsenseGatewaySensor)
    assert s.entity_description.name == f"Gateway {expected_display_name} status"
    assert s._opnsense_get_gateway_entry(expected_display_name) == {
        "name": gateway_name,
        "status": "online",
    }

    s.hass = MagicMock()
    s.entity_id = "sensor.gateway_status"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is True
    assert s.native_value == "online"


@pytest.mark.parametrize(
    "instance",
    [
        {"enabled": True},
        {"enabled": True, "name": ""},
        {"enabled": True, "name": None},
        {"enabled": True, "name": 7},
    ],
    ids=["missing-name", "blank-name", "non-string-none", "non-string-number"],
)
@pytest.mark.asyncio
async def test_compile_vpn_sensors_falls_back_to_uuid_when_name_is_unusable(
    make_config_entry: Callable[..., MockConfigEntry],
    instance: dict[str, Any],
) -> None:
    """VPN sensor compilation should use uuid for display name when `name` is unusable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        instance (dict[str, Any]): VPN instance payload compiled into an entity.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "wireguard": {
            "clients": {},
            "servers": {
                "wg-uuid": {**instance, "key_hash": "0123456789abcdef", "interface": "wg0"}
            },
        }
    }
    entry = make_config_entry()

    entities = await sensor_module._compile_vpn_sensors(entry, coordinator, coordinator.data)
    status_sensor = next(
        entity
        for entity in entities
        if entity.entity_description.key == "wireguard.servers.0123456789abcdef_wg0.status"
    )

    assert isinstance(status_sensor, OPNsenseVPNSensor)
    assert status_sensor.entity_description.name == "Wireguard Server wg-uuid status"


def test_vpn_sensor_key_malformed_key_marked_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed VPN sensor keys should fail closed to unavailable instead of raising.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"openvpn": {"servers": {"uuid1": {"name": "ovpn", "status": "up"}}}}
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "openvpn.servers.uuid1"
    desc.name = "Malformed VPN Key"
    desc.icon = "mdi:custom-icon"

    sensor = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.vpn_malformed_key"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is False
    assert sensor.icon == "mdi:custom-icon"


def test_gateway_sensor_missing_and_missing_prop(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway sensor should be unavailable when gateway missing or property missing.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord1 = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord1.data = {"gateways": {}}
    desc1 = MagicMock()
    desc1.key = "gateway.missing.status"
    desc1.name = "GW Missing"
    s1 = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord1, entity_description=desc1)
    s1.hass = MagicMock()
    s1.entity_id = "sensor.gw_missing"
    object.__setattr__(s1, "async_write_ha_state", lambda: None)
    s1._handle_coordinator_update()
    assert s1.available is False

    coord2 = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord2.data = {"gateways": {"gw1": {"name": "gw1"}}}
    desc2 = MagicMock()
    desc2.key = "gateway.gw1.delay"
    desc2.name = "GW NoProp"
    s2 = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord2, entity_description=desc2)
    s2.hass = MagicMock()
    s2.entity_id = "sensor.gw_noprop"
    object.__setattr__(s2, "async_write_ha_state", lambda: None)
    s2._handle_coordinator_update()
    assert s2.available is False


def test_gateway_lookup_handles_invalid_payloads_and_casefold_match(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway lookup should skip invalid payloads and fall back to case-insensitive names.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"gateways": []}
    desc = MagicMock()
    desc.key = "gateway.wan gateway.status"
    desc.name = "Gateway Status"
    sensor = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord, entity_description=desc)

    assert sensor._opnsense_get_gateway_entry("wan gateway") == {}

    coord.data = {
        "gateways": {
            "bad": [],
            "other": {"name": "LAN Gateway", "status": "online"},
            "wan": {"name": "WAN Gateway", "status": "online"},
        }
    }
    assert sensor._opnsense_get_gateway_entry("wan gateway") == {
        "name": "WAN Gateway",
        "status": "online",
    }


@pytest.mark.parametrize(
    ("sensor_class", "description_key", "state"),
    [
        pytest.param(
            OPNsenseGatewaySensor,
            "gateway",
            {"gateways": {"wan": {"name": "WAN", "status": "online"}}},
            id="gateway-missing-path",
        ),
        pytest.param(
            OPNsenseGatewaySensor,
            "gateway.wan",
            {"gateways": {"wan": {"name": "WAN", "status": "online"}}},
            id="gateway-missing-property",
        ),
        pytest.param(
            OPNsenseInterfaceSensor,
            "interface",
            {"interfaces": {"lan": {"name": "LAN", "status": "up"}}},
            id="interface-missing-path",
        ),
        pytest.param(
            OPNsenseInterfaceSensor,
            "interface.lan",
            {"interfaces": {"lan": {"name": "LAN", "status": "up"}}},
            id="interface-missing-property",
        ),
    ],
)
def test_sensors_with_invalid_description_key_are_unavailable(
    sensor_class: type[OPNsenseGatewaySensor | OPNsenseInterfaceSensor],
    description_key: str,
    state: dict[str, dict[str, dict[str, str]]],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway and interface sensors reject unparsable description keys.

    Args:
        sensor_class (type[OPNsenseGatewaySensor | OPNsenseInterfaceSensor]): Sensor class under test.
        description_key (str): Sensor description key selected for the scenario.
        state (dict[str, dict[str, dict[str, str]]]): Coordinator payload for the sensor class.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = description_key
    desc.name = "Invalid Description"

    sensor = sensor_class(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.invalid_description"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("sensor_class", "description_key", "state"),
    [
        pytest.param(
            OPNsenseGatewaySensor,
            "gateway",
            {"gateways": {"wan": {"name": "WAN", "status": "online"}}},
            id="gateway",
        ),
        pytest.param(
            OPNsenseInterfaceSensor,
            "interface",
            {"interfaces": {"lan": {"name": "LAN", "status": "up"}}},
            id="interface",
        ),
    ],
)
def test_sensors_with_invalid_icon_key_use_description_icon(
    sensor_class: type[OPNsenseGatewaySensor | OPNsenseInterfaceSensor],
    description_key: str,
    state: dict[str, dict[str, dict[str, str]]],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway and interface sensors fall back to their description icon.

    Args:
        sensor_class (type[OPNsenseGatewaySensor | OPNsenseInterfaceSensor]): Sensor class under test.
        description_key (str): Sensor description key selected for the scenario.
        state (dict[str, dict[str, dict[str, str]]]): Coordinator payload for the sensor class.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = description_key
    desc.name = "Invalid Icon"
    desc.icon = "mdi:gauge"

    sensor = sensor_class(config_entry=entry, coordinator=coord, entity_description=desc)

    assert sensor.icon == "mdi:gauge"


@pytest.mark.parametrize(
    ("carp_entry", "expected_value", "expected_icon", "expect_keys"),
    [
        (
            {
                "subnet": "192.168.1.20",
                "status": "BACKUP",
                "interface": "lan0",
                "vhid": 7,
                "advskew": 100,
                "advbase": 0,
                "subnet_bits": 24,
                "descr": "test carp",
                "mode": "carp",
            },
            "BACKUP",
            "mdi:backup-restore",
            ("interface", "vhid", "advskew", "advbase", "subnet_bits", "subnet", "descr", "mode"),
        ),
        (
            {"subnet": "10.0.0.1", "status": "MASTER"},
            "MASTER",
            "mdi:check-network",
            (),
        ),
        (
            {"subnet": "10.0.0.3", "status": "INIT"},
            "INIT",
            "mdi:close-network-outline",
            (),
        ),
    ],
)
def test_carp_sensor_attributes_and_icon(
    carp_entry: Any,
    expected_value: Any,
    expected_icon: Any,
    expect_keys: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parameterized attribute and icon checks for CARP sensor.

    Args:
        carp_entry (Any): CARP interface payload supplied to switch compilation.
        expected_value (Any): Expected entity value asserted by the test.
        expected_icon (Any): Expected icon selected for the scenario.
        expect_keys (Any): Expected keys present in the compiled entity collection.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"carp": {"interfaces": [carp_entry]}}

    desc = MagicMock()
    desc.key = (
        f"carp.interface."
        f"{slugify(carp_entry.get('interface', 'unknown'))}."
        f"{slugify(carp_entry['subnet'])}"
    )
    desc.name = "CARP Test"

    s = OPNsenseCarpInterfaceSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.carp_param"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is True
    assert s.native_value == expected_value
    assert s.icon == expected_icon
    attrs = s.extra_state_attributes
    assert attrs is not None
    for key in expect_keys:
        assert key in attrs


@pytest.mark.parametrize(
    ("summary", "expected_value", "expected_icon"),
    [
        (
            {
                "state": "healthy",
                "enabled": True,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 2,
                "master_count": 1,
                "backup_count": 1,
                "other_count": 0,
                "interfaces": ["lan", "wan"],
                "vips": [{"interface": "wan", "subnet": "1.2.3.4", "status": "MASTER"}],
            },
            "Healthy",
            "mdi:check-network",
        ),
        (
            {
                "state": "maintenance",
                "enabled": True,
                "maintenance_mode": True,
                "demotion": 0,
                "status_message": "",
                "vip_count": 1,
                "master_count": 1,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": ["wan"],
                "vips": [],
            },
            "Maintenance",
            "mdi:backup-restore",
        ),
        (
            {
                "state": "degraded",
                "enabled": True,
                "maintenance_mode": False,
                "demotion": 3,
                "status_message": "demoted",
                "vip_count": 1,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 1,
                "interfaces": ["wan"],
                "vips": [],
            },
            "Degraded",
            "mdi:close-network-outline",
        ),
        (
            {
                "state": "disabled",
                "enabled": False,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 1,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 1,
                "interfaces": ["wan"],
                "vips": [{"interface": "wan", "subnet": "1.2.3.5", "status": "INIT"}],
            },
            "Disabled",
            "mdi:close-network-outline",
        ),
        (
            {
                "state": "not_configured",
                "enabled": True,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 0,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": [],
                "vips": [],
            },
            "Not Configured",
            "mdi:backup-restore",
        ),
        (
            {
                "state": "unavailable",
                "enabled": False,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 0,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": [],
                "vips": [],
            },
            "unavailable",
            "mdi:gauge",
        ),
        (
            {
                "state": "unknown",
                "enabled": False,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 0,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": [],
                "vips": [],
            },
            "unknown",
            "mdi:gauge",
        ),
    ],
)
def test_carp_status_sensor_states_and_attributes(
    summary: dict[str, Any],
    expected_value: str,
    expected_icon: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Validate aggregate CARP status sensor state, icon, and attributes.

    Args:
        summary (dict[str, Any]): Aggregate lease mapping supplied by the coordinator.
        expected_value (str): Expected entity value asserted by the test.
        expected_icon (str): Expected icon selected for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {"carp": {"status_summary": summary}}

    desc = MagicMock()
    desc.key = "carp.status_summary"
    desc.name = "CARP Status"
    desc.icon = "mdi:gauge"

    sensor = OPNsenseCarpStatusSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == expected_value
    assert sensor.icon == expected_icon
    attrs = sensor.extra_state_attributes
    assert attrs is not None
    assert attrs.get("vip_count") == summary.get("vip_count")
    assert attrs.get("interfaces") == summary.get("interfaces")


def test_carp_status_sensor_normalizes_state_spacing_and_icon(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP status sensor should normalize spacing/underscores for non-special values.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "carp": {
            "status_summary": {
                "state": " not_configured ",
                "enabled": True,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 0,
                "master_count": 0,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": [],
                "vips": [],
            }
        }
    }

    desc = MagicMock()
    desc.key = "carp.status_summary"
    desc.name = "CARP Status"
    desc.icon = "mdi:gauge"

    sensor = OPNsenseCarpStatusSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_status_normalized"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == "Not Configured"
    assert sensor.icon == "mdi:backup-restore"


@pytest.mark.parametrize("summary_state", [None, ""])
def test_carp_status_sensor_fails_closed_for_missing_state(
    summary_state: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP status sensor should be unavailable when summary state is missing.

    Args:
        summary_state (Any): Aggregate lease state supplied for the summary sensor.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {"carp": {"status_summary": {"state": summary_state}}}

    desc = MagicMock()
    desc.key = "carp.status_summary"
    desc.name = "CARP Status"

    sensor = OPNsenseCarpStatusSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_status_missing"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("interface_name", "subnet", "expected_key"),
    [
        ("wan", "203.0.113.10", "carp.interface.wan.203_0_113_10"),
        (None, "10.0.0.5", "carp.interface.unknown.10_0_0_5"),
        ("!!!", "10.0.0.6", "carp.interface.unknown.10_0_0_6"),
        ("  lan0  ", " 10.0.0.7 ", "carp.interface.lan0.10_0_0_7"),
    ],
)
def test_build_carp_interface_sensor_key(
    interface_name: str | None,
    subnet: str,
    expected_key: str,
) -> None:
    """Build helper should produce stable CARP interface keys for edge cases.

    Args:
        interface_name (str | None): Interface name used to derive the sensor identity.
        subnet (str): Subnet value exercised by the tracker scenario.
        expected_key (str): Expected description key selected by entity compilation.
    """
    assert sensor_module._build_carp_interface_sensor_key(interface_name, subnet) == expected_key


@pytest.mark.parametrize(
    ("subnet", "equivalent_subnet"),
    [
        ("192.0.2.1/32", "192.0.2.1"),
        (
            "2001:db8::1/128",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
        ),
    ],
)
def test_build_carp_vip_sensor_key_normalizes_equivalent_subnet_text(
    subnet: str,
    equivalent_subnet: str,
) -> None:
    """Equivalent subnet text forms should map to the same CARP VIP key.

    Args:
        subnet (str): Subnet value exercised by the tracker scenario.
        equivalent_subnet (str): Equivalent subnet representation used to verify stable identity.
    """
    assert sensor_module._build_carp_vip_sensor_key(
        "7", subnet
    ) == sensor_module._build_carp_vip_sensor_key("7", equivalent_subnet)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("initial_subnet", "updated_subnet"),
    [
        ("192.0.2.1/32", "192.0.2.1"),
        (
            "2001:DB8::0001",
            "2001:db8::1",
        ),
    ],
)
async def test_carp_vip_sensor_matches_canonicalized_subnet_identity_on_updates(
    make_config_entry: Callable[..., MockConfigEntry],
    initial_subnet: str,
    updated_subnet: str,
) -> None:
    """CARP VIP updates should match across textual subnet variants.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        initial_subnet (str): Subnet value present before the coordinator refresh.
        updated_subnet (str): Subnet value supplied by the refreshed coordinator payload.
    """
    entry = make_config_entry(
        data={"entry_type": "carp"},
        entry_id="carp-entry",
        title="CARP VIP",
    )
    state: dict[str, Any] = {
        "carp": {
            "interfaces": [
                {
                    "vhid": "1",
                    "subnet": initial_subnet,
                    "status": "BACKUP",
                    "interface": "igc0",
                }
            ],
            "status_summary": {"state": "healthy"},
        }
    }
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Collect entities created by async_setup_entry.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    vip = next(
        entity for entity in created if entity.entity_description.key.startswith("carp.vip.")
    )
    initial_unique_id = vip.unique_id
    object.__setattr__(vip, "hass", MagicMock())
    object.__setattr__(vip, "async_write_ha_state", lambda: None)

    vip._handle_coordinator_update()
    assert vip.native_value == "BACKUP"
    assert vip.extra_state_attributes is not None
    assert vip.extra_state_attributes["subnet"] == initial_subnet

    state["carp"]["interfaces"][0]["subnet"] = updated_subnet
    state["carp"]["interfaces"][0]["status"] = "MASTER"
    vip._handle_coordinator_update()

    assert vip.unique_id == initial_unique_id
    assert vip.native_value == "MASTER"
    assert vip.extra_state_attributes is not None
    assert vip.extra_state_attributes["subnet"] == updated_subnet
    assert vip.entity_description.key == sensor_module._build_carp_vip_sensor_key(
        "1", updated_subnet
    )


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("carp.interface.wan.203_0_113_10", ("wan", "203_0_113_10")),
        ("carp.interface..10_0_0_1", ("unknown", "10_0_0_1")),
        ("carp.interface.wan", None),
        ("carp.status_summary", None),
        ("carp.interface.wan.", None),
    ],
)
def test_parse_carp_interface_sensor_key(
    key: str,
    expected: tuple[str, str] | None,
) -> None:
    """Parse helper should extract valid slugs and reject malformed keys.

    Args:
        key (str): Entity or payload key exercised by the parameterized case.
        expected (tuple[str, str] | None): Expected result asserted for the parameterized case.
    """
    assert sensor_module._parse_carp_interface_sensor_key(key) == expected


@pytest.mark.asyncio
async def test_compile_carp_interface_sensor_name_includes_interface(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Compiled CARP interface sensor names should include interface and VIP address.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    state = {
        "interfaces": {"wan": {"name": "WAN", "interface": "wan", "device": "igc0"}},
        "carp": {
            "interfaces": [
                {
                    "subnet": "203.0.113.10",
                    "interface": "wan",
                    "status": "MASTER",
                    "descr": "Primary WAN VIP",
                }
            ]
        },
    }
    coordinator.data = state

    entities = await sensor_module._compile_carp_interface_sensors(entry, coordinator, state)
    assert len(entities) == 1
    assert entities[0].entity_description.name == "CARP Interface: WAN: 203.0.113.10"
    assert entities[0].entity_description.key == "carp.interface.wan.203_0_113_10"


@pytest.mark.asyncio
async def test_compile_carp_interface_sensor_fallbacks_to_unknown_interface(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Compiled CARP interface sensor key should use unknown for unslugifiable interface names.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    state = {
        "interfaces": {},
        "carp": {
            "interfaces": [
                {
                    "subnet": "198.51.100.10",
                    "interface": "!!!",
                    "status": "MASTER",
                }
            ]
        },
    }
    coordinator.data = state

    entities = await sensor_module._compile_carp_interface_sensors(entry, coordinator, state)
    assert len(entities) == 1
    assert entities[0].entity_description.name == "CARP Interface: !!!: 198.51.100.10"
    assert entities[0].entity_description.key == "carp.interface.unknown.198_51_100_10"


def test_carp_interface_sensor_unavailable_for_malformed_key(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP interface sensor should be unavailable when description key is malformed.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "carp": {"interfaces": [{"subnet": "10.0.0.1", "interface": "lan0", "status": "MASTER"}]}
    }
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "carp.interface.invalid"
    desc.name = "Malformed CARP Key"

    sensor = OPNsenseCarpInterfaceSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_malformed_key"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is False


def test_carp_interface_sensor_disambiguates_same_subnet_by_interface(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP interface sensor should match both subnet and interface slug.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "carp": {
            "interfaces": [
                {"subnet": "10.0.0.1", "interface": "wan", "status": "BACKUP"},
                {"subnet": "10.0.0.1", "interface": "lan0", "status": "MASTER"},
            ]
        }
    }
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "carp.interface.lan0.10_0_0_1"
    desc.name = "CARP Disambiguated"

    sensor = OPNsenseCarpInterfaceSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.carp_disambiguated"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == "MASTER"


@pytest.mark.parametrize(
    ("desc_key", "cls", "main_check", "extra_check"),
    [
        (
            f"carp.interface.{slugify('lan0')}.{slugify('10.0.0.1')}",
            OPNsenseCarpInterfaceSensor,
            lambda s: s.native_value == "MASTER",
            lambda s: s.icon == "mdi:check-network",
        ),
        (
            "carp.status_summary",
            OPNsenseCarpStatusSensor,
            lambda s: s.native_value == "Healthy",
            lambda s: s.icon == "mdi:check-network",
        ),
        (
            "gateway.gw1.delay",
            OPNsenseGatewaySensor,
            lambda s: float(s.native_value) == pytest.approx(12.0),
            None,
        ),
        (
            "openvpn.servers.uuid1.status",
            OPNsenseVPNSensor,
            lambda s: "clients" in s.extra_state_attributes,
            None,
        ),
        ("telemetry.temps.sensor1", OPNsenseTempSensor, lambda s: s.native_value == 42, None),
        (
            "dhcp_leases.all",
            OPNsenseDHCPLeasesSensor,
            lambda s: isinstance(s.native_value, int),
            None,
        ),
    ],
)
def test_compiled_sensor_variants(
    desc_key: Any,
    cls: Any,
    main_check: Any,
    extra_check: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Table-driven checks for several sensor types using a common sample state.

    Args:
        desc_key (Any): Entity description key selected for the scenario.
        cls (Any): Entity class expected to handle the selected description.
        main_check (Any): Assertion callback for the entity primary value.
        extra_check (Any): Assertion callback for additional entity attributes.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "carp": {
            "interfaces": [
                {"subnet": "10.0.0.1", "status": "MASTER", "interface": "lan0", "vhid": 1}
            ],
            "status_summary": {
                "state": "healthy",
                "enabled": True,
                "maintenance_mode": False,
                "demotion": 0,
                "status_message": "",
                "vip_count": 1,
                "master_count": 1,
                "backup_count": 0,
                "other_count": 0,
                "interfaces": ["lan0"],
                "vips": [{"interface": "lan0", "subnet": "10.0.0.1", "status": "MASTER"}],
            },
        },
        "gateways": {"gw1": {"name": "gw1", "delay": "12ms", "loss": "0", "status": "online"}},
        "openvpn": {
            "servers": {
                "uuid1": {
                    "name": "ovpn",
                    "status": "up",
                    "clients": [{"name": "c1", "status": "up"}],
                }
            }
        },
        "telemetry": {"temps": {"sensor1": {"temperature": 42, "device_id": "dev1"}}},
        "dhcp_leases": {
            "leases": {"lan": [{"address": "192.168.1.2"}]},
            "lease_interfaces": {"lan": "LAN"},
        },
    }

    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    desc = MagicMock()
    desc.key = desc_key
    desc.name = "Test"

    s = cls(config_entry=entry, coordinator=coordinator, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is True
    assert main_check(s)
    if extra_check:
        assert extra_check(s)


@pytest.mark.parametrize(
    (
        "state",
        "desc_key",
        "expected_available",
        "expected_value",
        "expect_clients",
        "expect_extra_keys",
    ),
    [
        (
            {"openvpn": {"servers": {}}},
            "openvpn.servers.uuid_missing.status",
            False,
            None,
            False,
            (),
        ),
        (
            {"openvpn": {"servers": {"uuid1": {"name": "ovpn1", "enabled": False}}}},
            "openvpn.servers.uuid1.connected_clients",
            False,
            None,
            False,
            (),
        ),
        (
            {
                "openvpn": {
                    "servers": {"uuid1": {"uuid": "uuid1", "name": "ovpn1", "enabled": False}}
                }
            },
            "openvpn.servers.uuid1.status",
            True,
            "disabled",
            False,
            ("uuid", "name", "enabled"),
        ),
        (
            {
                "openvpn": {
                    "servers": {
                        "uuid1": {
                            "uuid": "uuid1",
                            "name": "ovpn1",
                            "status": "up",
                            "enabled": True,
                            "connected_clients": 1,
                            "clients": [{"name": "c1", "status": "up", "bytes_sent": 10}],
                        }
                    }
                }
            },
            "openvpn.servers.uuid1.status",
            True,
            "up",
            True,
            ("uuid", "name", "enabled", "connected_clients"),
        ),
    ],
)
def test_vpn_sensor_variants(
    state: dict[str, Any],
    desc_key: Any,
    expected_available: bool,
    expected_value: Any,
    expect_clients: Any,
    expect_extra_keys: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parameterised tests for OPNsenseVPNSensor to hit key branches in the update handler.

    Args:
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        desc_key (Any): Entity description key selected for the scenario.
        expected_available (bool): Expected entity availability for the scenario.
        expected_value (Any): Expected entity value asserted by the test.
        expect_clients (Any): Expected client details in the sensor attributes.
        expect_extra_keys (Any): Expected keys present in the entity extra attributes.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state

    desc = MagicMock()
    desc.key = desc_key
    desc.name = "VPN Test"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is expected_available
    if expected_available:
        assert s.native_value == expected_value
        attrs = s.extra_state_attributes
        assert attrs is not None
        if expect_clients:
            assert "clients" in attrs
            assert isinstance(attrs["clients"], list)
            assert attrs["clients"][0]["name"] == "c1"
        for key in expect_extra_keys:
            assert key in attrs


def test_vpn_sensor_unavailable_when_instance_container_is_not_mapping(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed VPN instance container should mark VPNSensor unavailable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "openvpn": {
            "servers": "bad-servers",
        }
    }

    desc = MagicMock()
    desc.key = "openvpn.servers.uuid1.status"
    desc.name = "VPN Test"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is False


def test_vpn_sensor_skips_malformed_client_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed nested VPN client rows should be skipped and valid clients still parsed.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "openvpn": {
            "servers": {
                "uuid1": {
                    "name": "ovpn1",
                    "status": "up",
                    "clients": [
                        "bad-client-row",
                        {"name": "good", "status": "up", "bytes_recv": 5},
                    ],
                }
            }
        }
    }
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state

    desc = MagicMock()
    desc.key = "openvpn.servers.uuid1.status"
    desc.name = "VPN Test"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_malformed_client"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is True
    attrs = s.extra_state_attributes
    assert attrs is not None
    assert attrs.get("clients", []) == [{"name": "good", "status": "up", "bytes_recv": 5}]


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, ZeroDivisionError])
def test_vpn_sensor_handles_exceptions_from_instance_get(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPNSensor marks itself unavailable when instance access raises.

    The test injects a broken instance object whose ``get`` method raises the
    requested exception so the handler exercises its defensive exception path.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenInstance(dict):
        """Mapping that raises from ``get`` for sensor error-path testing."""

        def __init__(self, exc: type[Exception]) -> None:
            """Initialize BrokenInstance.

            Args:
                exc (type[Exception]): Exc provided by pytest or the test case.
            """
            super().__init__({"enabled": True})
            self._exc = exc

        def get(self, *args: object, **kwargs: object) -> Never:
            """Raise the configured exception when the sensor reads the mapping.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                self._exc: Always raised to exercise sensor exception handling.
            """
            raise self._exc("simulated")

    entry = make_config_entry()
    broken = BrokenInstance(exc_type)

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"openvpn": {"servers": {"uuid1": broken}}}

    desc = MagicMock()
    desc.key = "openvpn.servers.uuid1.status"
    desc.name = "VPN Broken"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_broken"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is False


@pytest.mark.parametrize(
    ("coord_data", "key"),
    [
        ({"openvpn": {"servers": {"uuid1": "not-a-mapping"}}}, "openvpn.servers.uuid1.status"),
        (
            {"openvpn": {"servers": {"uuid1": {"clients": "not-a-list", "status": "up"}}}},
            "openvpn.servers.uuid1.status",
        ),
        (
            {"openvpn": {"servers": {"uuid1": {"clients": ["not-a-mapping"], "status": "up"}}}},
            "openvpn.servers.uuid1.status",
        ),
    ],
)
def test_vpn_sensor_fails_closed_for_malformed_instance_members(
    coord_data: dict[str, Any],
    key: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VPN sensor should mark unavailable when matched instance members are malformed.

    Args:
        coord_data (dict[str, Any]): Coordinator payload used for this test scenario.
        key (str): Entity or payload key exercised by the parameterized case.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data
    desc = MagicMock()
    desc.key = key
    desc.name = "VPN Malformed Member"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_malformed_member"
    object.__setattr__(s, "async_write_ha_state", lambda: None)

    s._handle_coordinator_update()

    assert s.available is False


@pytest.mark.parametrize(
    ("coord_data", "expected_available", "expected_value", "expect_device"),
    [
        ([], False, None, False),
        ({"telemetry": {}}, False, None, False),
        ({"telemetry": {"temps": {"other": {"temperature": 55}}}}, False, None, False),
        (
            {"telemetry": {"temps": {"sensor1": {"temperature": 55, "device_id": "dev0"}}}},
            True,
            55,
            True,
        ),
    ],
)
def test_temp_sensor_basic_variants(
    coord_data: Any,
    expected_available: bool,
    expected_value: Any,
    expect_device: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Temp sensor should handle non-mapping/missing and successful value extraction.

    Args:
        coord_data (Any): Coordinator payload used for this test scenario.
        expected_available (bool): Expected entity availability for the scenario.
        expected_value (Any): Expected entity value asserted by the test.
        expect_device (Any): Expected device association for the sensor.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data

    desc = MagicMock()
    desc.key = "telemetry.temps.sensor1"
    desc.name = "Temp Test"

    s = OPNsenseTempSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.temp_test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is expected_available
    if expected_available:
        assert s.native_value == expected_value
        if expect_device:
            attrs = s.extra_state_attributes
            assert attrs is not None
            assert attrs.get("device_id") == "dev0"


@pytest.mark.parametrize(
    "description_key",
    [
        pytest.param("telemetry.temps", id="missing-sensor-key"),
        pytest.param("foo.bar.sensor1", id="wrong-prefix"),
    ],
)
def test_temp_sensor_invalid_description_key_marked_unavailable(
    description_key: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Invalid temp sensor keys should fail closed to unavailable instead of raising.

    Args:
        description_key (str): Sensor description key selected for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"telemetry": {"temps": {"sensor1": {"temperature": 55, "device_id": "dev0"}}}}
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = description_key
    desc.name = "Invalid Temp Key"

    s = OPNsenseTempSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.temp_invalid_key"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is False


def test_temp_sensor_malformed_temps_container_on_update(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Temp sensor should become unavailable when a later update has malformed temps.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "telemetry": {"temps": {"sensor1": {"temperature": 55, "device_id": "dev0"}}},
    }

    desc = MagicMock()
    desc.key = "telemetry.temps.sensor1"
    desc.name = "Temp Test"

    s = OPNsenseTempSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.temp_test"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is True
    assert s.native_value == 55

    coord.data = {"telemetry": {"temps": "bad"}}
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, ZeroDivisionError])
def test_temp_sensor_handles_index_exceptions(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Temp sensor should mark itself unavailable when indexing temp raises exceptions.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenTemp:
        """Value object that raises when indexed by the temperature sensor."""

        def __init__(self, exc: type[Exception]) -> None:
            """Initialize BrokenTemp.

            Args:
                exc (type[Exception]): Exc provided by pytest or the test case.
            """
            self._exc = exc

        def __bool__(self) -> bool:
            """Bool.

            Returns:
                bool: Truthy result allowing the mapping access failure to run.
            """
            return True

        def __getitem__(self, key: str) -> None:
            """Raise the configured exception when the sensor indexes the temperature mapping.

            Args:
                key (str): Key provided by pytest or the test case.

            Raises:
                self._exc: Always raised to exercise temperature sensor handling.
            """
            raise self._exc("simulated")

    entry = make_config_entry()
    broken = BrokenTemp(exc_type)

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"telemetry": {"temps": {"sensor1": broken}}}

    desc = MagicMock()
    desc.key = "telemetry.temps.sensor1"
    desc.name = "Temp Broken"

    s = OPNsenseTempSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.temp_broken"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    assert s.available is False


@pytest.mark.parametrize(
    ("sensor_class", "description_key", "entity_id"),
    [
        pytest.param(
            OPNsenseTempSensor,
            "telemetry.temps.sensor1",
            "sensor.temp_malformed",
            id="temperature",
        ),
        pytest.param(
            OPNsenseFilesystemSensor,
            "telemetry.filesystems.root",
            "sensor.filesystem_malformed",
            id="filesystem",
        ),
    ],
)
def test_sensors_fail_closed_for_malformed_telemetry_payload(
    sensor_class: type[OPNsenseTempSensor | OPNsenseFilesystemSensor],
    description_key: str,
    entity_id: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Sensors should mark unavailable when telemetry is not a mapping.

    Args:
        sensor_class (type[OPNsenseTempSensor | OPNsenseFilesystemSensor]): Sensor class under test.
        description_key (str): Entity description key selected for the scenario.
        entity_id (str): Entity ID assigned to the sensor under test.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"telemetry": "not-a-mapping"}
    desc = MagicMock()
    desc.key = description_key
    desc.name = "Malformed Telemetry"

    sensor = sensor_class(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = entity_id
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    "coord_data",
    [
        [],
        {"telemetry": {"filesystems": "not-a-list"}},
        {"telemetry": {"filesystems": ["not-a-mapping"]}},
        {"telemetry": {"filesystems": [{"mountpoint": "/var", "used_pct": 5}]}},
        {"telemetry": {"filesystems": [{"mountpoint": "/", "device": "/dev/gpt/rootfs"}]}},
    ],
    ids=[
        "state-not-mapping",
        "filesystems-not-list",
        "entry-not-mapping",
        "filesystem-not-found",
        "missing-used-pct",
    ],
)
def test_filesystem_sensor_fails_closed_for_malformed_filesystems(
    coord_data: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Filesystem sensor should become unavailable for malformed filesystem payloads.

    Args:
        coord_data (Any): Coordinator payload used for this test scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data
    desc = MagicMock()
    desc.key = "telemetry.filesystems.root"
    desc.name = "Filesystem Root"

    sensor = OPNsenseFilesystemSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.filesystem_root"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("desc_key", "state", "expect_close_icon"),
    [
        (
            "openvpn.servers.uuid1.status",
            {"openvpn": {"servers": {"uuid1": {"name": "ovpn", "status": "up"}}}},
            False,
        ),
        (
            "openvpn.servers.uuid1.status",
            {"openvpn": {"servers": {"uuid1": {"name": "ovpn", "status": "down"}}}},
            True,
        ),
        (
            "openvpn.servers.uuid1.connected_clients",
            {"openvpn": {"servers": {"uuid1": {"name": "ovpn", "connected_clients": 1}}}},
            False,
        ),
    ],
)
def test_vpn_sensor_icon_variants(
    desc_key: Any,
    state: dict[str, Any],
    expect_close_icon: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Verify VPNSensor.icon for status up/down and fallback to description icon for non-status.

    Args:
        desc_key (Any): Entity description key selected for the scenario.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        expect_close_icon (Any): Expected icon for a closed-state entity.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state

    desc = MagicMock()
    desc.key = desc_key
    desc.name = "VPN Icon Test"
    desc.icon = "mdi:custom-icon"

    s = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.vpn_icon"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()

    if expect_close_icon:
        assert s.icon == "mdi:close-network-outline"
    else:
        assert s.icon != "mdi:close-network-outline"


def test_build_vpn_sensor_description_uses_gauge_icon_for_generic_properties() -> None:
    """VPN sensor descriptions should use the gauge icon for unclassified properties."""
    description = sensor_module._build_vpn_sensor_description(
        "wireguard",
        "servers",
        "uuid1",
        "wg0",
        "uptime",
    )

    assert description.icon == "mdi:gauge"


@pytest.mark.parametrize(
    "prop_name",
    [
        "total_bytes_recv_kilobytes_per_second",
        "total_bytes_sent_kilobytes_per_second",
    ],
)
def test_build_vpn_rate_sensor_description_suggests_megabits_per_second(
    prop_name: str,
) -> None:
    """VPN byte-rate sensors should prefer megabits per second for display.

    Args:
        prop_name (str): Entity property inspected by the test.
    """
    description = sensor_module._build_vpn_sensor_description(
        "wireguard",
        "clients",
        "uuid1",
        "wg0",
        prop_name,
    )

    assert description.native_unit_of_measurement == UnitOfDataRate.KILOBYTES_PER_SECOND
    assert description.suggested_unit_of_measurement == UnitOfDataRate.MEGABITS_PER_SECOND
    assert description.device_class == SensorDeviceClass.DATA_RATE


@pytest.mark.parametrize(
    ("input_value", "expected"),
    [
        (None, ""),
        ("", ""),
        ("/", "root"),
        ("/boot", "boot"),
        ("/var/log", "var_log"),
        ("var/log/", "var_log"),
        ("//multiple///slashes//", "multiple___slashes"),
        ("relative/path", "relative_path"),
    ],
)
def test_slugify_filesystem_mountpoint(input_value: Any, expected: str) -> None:
    """slugify_filesystem_mountpoint should convert mountpoints to slugs.

    Args:
        input_value (Any): Raw value passed through the formatting helper.
        expected (str): Expected result asserted for the parameterized case.
    """
    assert slugify_filesystem_mountpoint(input_value) == expected


@pytest.mark.parametrize(
    ("input_value", "expected"),
    [
        (None, ""),
        ("", ""),
        ("/", "root"),
        ("/boot", "/boot"),
        ("/var/log", "/var/log"),
        ("var/log/", "var/log"),
        ("//multiple///slashes//", "//multiple///slashes"),
    ],
)
def test_normalize_filesystem_mountpoint(input_value: Any, expected: str) -> None:
    """normalize_filesystem_mountpoint should strip trailing slashes and handle root.

    Args:
        input_value (Any): Raw value passed through the formatting helper.
        expected (str): Expected result asserted for the parameterized case.
    """
    assert normalize_filesystem_mountpoint(input_value) == expected


@pytest.mark.parametrize(
    ("samples", "expected_states"),
    [
        ([{"usage_total": 0}], [(True, 0)]),
        (
            [{"usage_total": 7}, {"usage_total": 0}, {"usage_total": 1}, {"usage_total": 0}],
            [(True, 7), (True, 0), (True, 1), (True, 0)],
        ),
        (
            [{"usage_total": 5}, {}, {"usage_total": None}, {"usage_total": 0}],
            [(True, 5), (False, None), (False, None), (True, 0)],
        ),
    ],
)
def test_static_cpu_reports_zero_and_recovers_from_missing_samples(
    samples: list[dict[str, int | None]],
    expected_states: list[tuple[bool, int | None]],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Publish valid zero CPU samples and recover after missing samples.

    Args:
        samples (list[dict[str, int | None]]): Consecutive CPU usage mappings.
        expected_states (list[tuple[bool, int | None]]): Expected availability and values.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "telemetry.cpu.usage_total"
    desc.name = "CPU Total"

    sensor = OPNsenseStaticKeySensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.cpu_total"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    for cpu_map, (expected_available, expected_value) in zip(samples, expected_states, strict=True):
        coord.data = {"telemetry": {"cpu": cpu_map}}
        sensor._handle_coordinator_update()
        assert sensor.available is expected_available
        if expected_available:
            assert sensor.native_value == expected_value


def test_gateway_empty_string_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway sensor should be unavailable for empty status strings.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"gateways": {"gw1": {"name": "gw1", "status": ""}}}
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "gateway.gw1.status"
    desc.name = "Gateway Status"

    s = OPNsenseGatewaySensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.gw_empty"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


def test_interface_status_icon_up(make_config_entry: Callable[..., MockConfigEntry]) -> None:
    """Interface status sensor shows an 'up' icon when status is up.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"interfaces": {"lan": {"name": "LAN", "status": "up", "interface": "lan0"}}}
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "interface.lan.status"
    desc.name = "LAN Status"

    s = OPNsenseInterfaceSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.lan_status_up"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.icon != "mdi:close-network-outline"


def test_interface_sensor_with_dotted_key_parses_interface_name(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Interface sensor should parse dotted interface keys.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "wan.vlan.100": {
                "name": "WAN VLAN 100",
                "inbytes": 321,
                "status": "up",
                "interface": "igc0",
            }
        }
    }
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "interface.wan.vlan.100.inbytes"
    desc.name = "WAN VLAN 100 inbytes"

    sensor = OPNsenseInterfaceSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.wan_vlan_100_inbytes"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 321


@pytest.mark.asyncio
async def test_interface_rate_sensor_unavailable_when_counter_disappears_mid_refresh(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Interface rate sensors should become unavailable when a derived counter disappears.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "eth0": {
                "name": "eth0",
                "inbytes_kilobytes_per_second": 123,
                "inbytes": 2048,
                "status": "up",
                "interface": "eth0",
                "device": "eth0",
            }
        }
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, state)
    rate_sensor = next(
        entity
        for entity in entities
        if entity.entity_description.key == "interface.eth0.inbytes_kilobytes_per_second"
    )
    rate_sensor.hass = MagicMock()
    rate_sensor.entity_id = "sensor.eth0_inbytes_kilobytes_per_second"
    object.__setattr__(rate_sensor, "async_write_ha_state", lambda: None)

    rate_sensor._handle_coordinator_update()
    assert rate_sensor.available is True
    assert rate_sensor.native_value == 123

    coordinator.data = {
        "interfaces": {
            "eth0": {
                "name": "eth0",
                "inbytes": 4096,
                "status": "up",
                "interface": "eth0",
                "device": "eth0",
            }
        }
    }

    rate_sensor._handle_coordinator_update()
    assert rate_sensor.available is False


def test_gateway_sensor_with_dotted_key_parses_gateway_name_and_icon(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Gateway sensor should parse dotted gateway names and status icon logic.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "gateways": {
            "wan-gw": {
                "name": "WAN.Gateway",
                "status": "offline",
                "address": "198.51.100.1",
            }
        }
    }
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = "gateway.WAN.Gateway.status"
    desc.name = "WAN.Gateway Status"

    sensor = OPNsenseGatewaySensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.wan_gateway_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == "offline"
    assert sensor.icon == "mdi:close-network-outline"


@pytest.mark.parametrize(
    (
        "description_key",
        "description_name",
        "interface_values",
        "expected_available",
        "expected_native_value",
        "expected_enabled_attribute",
    ),
    [
        pytest.param(
            "interface.wan.status",
            "WAN Status",
            {"status": "up", "enabled": False},
            False,
            None,
            False,
            id="status-disabled-preserves-enabled-attribute",
        ),
        pytest.param(
            "interface.wan.inbytes",
            "WAN In Bytes",
            {"status": "up", "enabled": False, "inbytes": 2048},
            False,
            None,
            None,
            id="metric-disabled",
        ),
        pytest.param(
            "interface.wan.status",
            "WAN Status",
            {"status": "up", "enabled": None},
            True,
            "up",
            None,
            id="status-enabled-unknown",
        ),
    ],
)
def test_interface_sensor_enabled_state_handling(
    description_key: str,
    description_name: str,
    interface_values: dict[str, Any],
    expected_available: bool,
    expected_native_value: Any,
    expected_enabled_attribute: bool | None,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Interface sensors should handle false and unknown enabled states.

    Args:
        description_key (str): Sensor description key selected for the scenario.
        description_name (str): Human-readable description name expected for the sensor.
        interface_values (dict[str, Any]): Interface payload used to evaluate sensor availability and value.
        expected_available (bool): Expected entity availability for the scenario.
        expected_native_value (Any): Expected native sensor value asserted by the test.
        expected_enabled_attribute (bool | None): Expected enabled attribute in the sensor state.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "wan": {
                "name": "WAN",
                "interface": "wan",
                **interface_values,
            }
        }
    }
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    entry = make_config_entry()

    desc = MagicMock()
    desc.key = description_key
    desc.name = description_name

    sensor = OPNsenseInterfaceSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = f"sensor.{description_key.replace('.', '_')}"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is expected_available
    if expected_native_value is None:
        assert sensor.native_value is None
    else:
        assert sensor.native_value == expected_native_value

    attrs = sensor.extra_state_attributes
    if expected_enabled_attribute is None:
        assert attrs is None or "enabled" not in attrs
    else:
        assert attrs is not None
        assert attrs["enabled"] is expected_enabled_attribute


@pytest.mark.parametrize(
    "coord_data",
    [
        {"interfaces": "not-a-mapping"},
        {"interfaces": {"lan": {"name": "LAN", "status": "up"}}},
    ],
    ids=["interfaces-not-mapping", "interface-not-found"],
)
def test_interface_sensor_fails_closed_for_missing_interface_payloads(
    coord_data: dict[str, Any],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Interface sensor should be unavailable when interface state cannot be found.

    Args:
        coord_data (dict[str, Any]): Coordinator payload used for this test scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data
    desc = MagicMock()
    desc.key = "interface.wan.status"
    desc.name = "WAN Status"

    sensor = OPNsenseInterfaceSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.wan_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("leases_val", "lease_interfaces_val"),
    [
        ([], {"lan": "LAN"}),
        ({"lan": [{"address": "192.168.1.2"}]}, []),
        (None, {"lan": "LAN"}),
    ],
)
def test_dhcp_leases_all_non_mapping(
    leases_val: Any,
    lease_interfaces_val: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """DHCP Leases 'all' sensor should be unavailable when leases or lease_interfaces are not mappings.

    Args:
        leases_val (Any): Lease collection supplied to the DHCP sensor compiler.
        lease_interfaces_val (Any): Per-interface lease mapping supplied to the compiler.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"dhcp_leases": {"leases": leases_val, "lease_interfaces": lease_interfaces_val}}

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP All"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_all"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize("key", ["dhcp_leases.all", "dhcp_leases.lan"])
def test_dhcp_leases_sensor_handles_none_payload(
    key: str, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """DHCP leases sensors should be unavailable when coordinator data contains a null DHCP payload.

    Args:
        key (str): Entity or payload key exercised by the parameterized case.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"dhcp_leases": None}

    desc = MagicMock()
    desc.key = key
    desc.name = "DHCP Leases"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_leases"

    writes: list[bool] = []

    def collector() -> None:
        """Collect availability when the entity state is written."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._handle_coordinator_update()

    assert s.available is False
    assert writes == [False]


@pytest.mark.parametrize("leases", [None, []])
def test_dhcp_leases_interface_sensor_handles_non_mapping_leases(
    leases: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """DHCP interface leases sensor should be unavailable when leases are not a mapping.

    Args:
        leases (Any): Lease records supplied to the DHCP sensor compiler.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"dhcp_leases": {"leases": leases}}

    desc = MagicMock()
    desc.key = "dhcp_leases.lan"
    desc.name = "DHCP LAN"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_lan"

    writes: list[bool] = []

    def collector() -> None:
        """Collect availability when the entity state is written."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._handle_coordinator_update()

    assert s.available is False
    assert writes == [False]


def test_dhcp_leases_interface_sensor_handles_non_list_interface(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """DHCP interface lease sensor should be unavailable when interface leases are not a list.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"dhcp_leases": {"leases": {"lan": "not-a-list"}}}

    desc = MagicMock()
    desc.key = "dhcp_leases.lan"
    desc.name = "DHCP LAN"

    sensor = OPNsenseDHCPLeasesSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.dhcp_lan"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("key", "coord_data"),
    [
        (
            "dhcp_leases.all",
            {
                "dhcp_leases": {
                    "leases": {"lan": ["not-a-mapping"]},
                    "lease_interfaces": {"lan": "LAN"},
                }
            },
        ),
        (
            "dhcp_leases.lan",
            {"dhcp_leases": {"leases": {"lan": ["not-a-mapping"]}}},
        ),
    ],
)
def test_dhcp_leases_sensor_fails_closed_for_scalar_lease_rows(
    key: str,
    coord_data: dict[str, Any],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """DHCP leases sensors should mark unavailable when a lease row is malformed.

    Args:
        key (str): Entity or payload key exercised by the parameterized case.
        coord_data (dict[str, Any]): Coordinator payload used for this test scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = coord_data

    desc = MagicMock()
    desc.key = key
    desc.name = "DHCP Scalar Lease"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_scalar_lease"

    writes: list[bool] = []

    def collector() -> None:
        """Collect availability when the entity state is written."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._available = True

    s._handle_coordinator_update()

    assert s.available is False
    assert writes == [False]


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError, ZeroDivisionError])
def test_dhcp_leases_handles_exceptions(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """DHCP lease aggregation marks the sensor unavailable on lease errors.

    The test injects a broken lease object whose ``get`` method raises the
    requested exception so the aggregation loop exercises its exception path.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLease:
        """Lease mapping that raises from ``get`` for error-path testing."""

        def __init__(self, exc: type[Exception]) -> None:
            """Initialize BrokenLease.

            Args:
                exc (type[Exception]): Exc provided by pytest or the test case.
            """
            self._exc = exc

        def get(self, *args: object, **kwargs: object) -> Never:
            """Raise the configured exception when the DHCP lease mapping is read.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                self._exc: Always raised to exercise lease sensor handling.
            """
            raise self._exc("simulated")

    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "dhcp_leases": {
            "leases": {"lan": [BrokenLease(exc_type)]},
            "lease_interfaces": {"lan": "LAN"},
        }
    }

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP Broken Iteration"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_broken"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError, ZeroDivisionError])
def test_dhcp_lease_interfaces_items_raises(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Ensure exceptions raised by lease_interfaces.items() are caught and sensor becomes unavailable.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLeaseInterfaces(dict):
        """Lease-interface mapping that raises while iterating items."""

        def items(self) -> Never:
            """Raise the parametrized exception when lease interfaces are iterated.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                exc_type: Always raised to test interface iteration failures.
            """
            raise exc_type("simulated")

    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "dhcp_leases": {
            "leases": {"lan": [{"address": "192.168.1.2"}]},
            "lease_interfaces": BrokenLeaseInterfaces({"lan": "LAN"}),
        }
    }

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP Broken LeaseInterfaces"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_broken_items"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError, ZeroDivisionError])
def test_dhcp_leases_iterable_raises_on_iter(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Ensure exceptions raised while iterating the leases list are caught and sensor becomes unavailable.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLeaseList(list):
        """Lease list that raises when the sensor begins iteration."""

        def __iter__(self) -> Never:
            """Raise the parametrized exception when the lease list is iterated.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                exc_type: Always raised to test iterable failure handling.
            """
            raise exc_type("simulated")

    entry = make_config_entry()

    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "dhcp_leases": {
            "leases": {"lan": BrokenLeaseList([{"address": "192.168.1.2"}])},
            "lease_interfaces": {"lan": "LAN"},
        }
    }

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP Broken Iterable"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_broken_iter"
    object.__setattr__(s, "async_write_ha_state", lambda: None)
    s._handle_coordinator_update()
    assert s.available is False


def test_dhcp_leases_inner_except_writes_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Inner DHCP lease errors write an unavailable state to Home Assistant.

    The test records ``self._available`` at each write so a captured ``False``
    proves the inner exception branch executed before the state update.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLease:
        """Lease mapping that raises during the inner aggregation loop."""

        def get(self, *args: object, **kwargs: object) -> Never:
            """Raise ``KeyError`` when the sensor reads the lease mapping.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                TypeError: If a supplied argument has an unsupported type.
            """
            raise TypeError("simulated")

    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "dhcp_leases": {
            "leases": {"lan": [BrokenLease()]},
            "lease_interfaces": {"lan": "LAN"},
        }
    }

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP Inner Except Collector"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_inner_collector"

    writes: list[bool] = []

    def collector() -> None:
        """Collector."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._handle_coordinator_update()

    assert writes, "async_write_ha_state was not called"
    assert any(w is False for w in writes), f"expected a False write captured, got {writes}"


def test_dhcp_leases_items_except_writes_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Verify exceptions from lease_interfaces.items() cause unavailable state and write.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLeaseInterfaces(dict):
        """Lease-interface mapping that raises during item iteration."""

        def items(self) -> Never:
            """Raise ``KeyError`` when interface items are requested.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                KeyError: Always raised to exercise item-iteration fallback handling.
            """
            raise KeyError("simulated")

    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {
        "dhcp_leases": {
            "leases": {"lan": [{"address": "192.168.1.2"}]},
            "lease_interfaces": BrokenLeaseInterfaces({"lan": "LAN"}),
        }
    }

    desc = MagicMock()
    desc.key = "dhcp_leases.all"
    desc.name = "DHCP Items Except Collector"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_items_collector"

    writes: list[bool] = []

    def collector() -> None:
        """Collector."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._handle_coordinator_update()

    assert writes, "async_write_ha_state was not called"
    assert any(w is False for w in writes), f"expected a False write captured, got {writes}"


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError, ZeroDivisionError])
def test_dhcp_leases_per_interface_handles_exceptions(
    exc_type: type[Exception], make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Per-interface DHCP lease errors mark the sensor unavailable and write state.

    This exercises the branch that sums leases for one interface while a broken
    lease object raises inside the surrounding exception handler.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenLease(dict):
        """Lease mapping that raises while reading per-interface data."""

        def __init__(self, exc: type[Exception]) -> None:
            """Initialize BrokenLease.

            Args:
                exc (type[Exception]): Exc provided by pytest or the test case.
            """
            super().__init__({"address": "192.168.1.2"})
            self._exc = exc

        def get(self, *args: object, **kwargs: object) -> Never:
            """Raise the configured exception when per-interface lease data is read.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.

            Returns:
                Never: No value because the test double always raises.

            Raises:
                self._exc: Always raised to test per-interface error handling.
            """
            raise self._exc("simulated")

    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"dhcp_leases": {"leases": {"lan": [BrokenLease(exc_type)]}}}

    desc = MagicMock()
    desc.key = "dhcp_leases.lan"
    desc.name = "DHCP Per-Interface Broken"

    s = OPNsenseDHCPLeasesSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    s.hass = MagicMock()
    s.entity_id = "sensor.dhcp_per_if_broken"

    writes: list[bool] = []

    def collector() -> None:
        """Collector."""
        writes.append(bool(getattr(s, "_available", None)))

    object.__setattr__(s, "async_write_ha_state", collector)
    s._handle_coordinator_update()

    assert writes, "async_write_ha_state was not called"
    assert any(w is False for w in writes), f"expected a False write captured, got {writes}"


def capture_reconciled_desired_entities(
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    """Capture reconciliation desired entities during setup.

    Returns:
        dict[str, Any]: Mutable capture populated by the reconciliation callback.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
    """
    captured: dict[str, Any] = {}

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: str | None = None,
    ) -> None:
        """Capture entities passed to ``record_desired_entities``.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (str | None): Optional prefix of retained registry entries.
        """
        captured["entities"] = entities

    monkeypatch.setattr(sensor_module, "record_desired_entities", capture)
    return captured


def setup_sensor_reconciliation_entry(
    make_config_entry: Callable[..., MockConfigEntry],
    coordinator_data: dict[str, Any],
    *,
    sync_telemetry: bool = False,
    sync_vnstat: bool = False,
    sync_speedtest: bool = False,
    sync_nut: bool = False,
    sync_smart: bool = False,
    sync_gateways: bool = False,
    sync_interfaces: bool = False,
    sync_carp: bool = False,
    sync_dhcp_leases: bool = False,
    sync_vpn: bool = False,
    sync_certificates: bool = False,
    sync_unbound_stats: bool = False,
    opnsense_client: object | None = None,
) -> MockConfigEntry:
    """Create a sensor test entry with coordinator runtime data preconfigured.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates Home Assistant
            config entries.
        coordinator_data (dict[str, Any]): Coordinator state exposed to the sensor platform.
        sync_telemetry (bool): Whether telemetry sensor synchronization is enabled.
        sync_vnstat (bool): Whether vnStat sensor synchronization is enabled.
        sync_speedtest (bool): Whether speed-test sensor synchronization is enabled.
        sync_nut (bool): Whether NUT UPS sensor synchronization is enabled.
        sync_smart (bool): Whether SMART sensor synchronization is enabled.
        sync_gateways (bool): Whether gateway sensor synchronization is enabled.
        sync_interfaces (bool): Whether interface sensor synchronization is enabled.
        sync_carp (bool): Whether CARP sensor synchronization is enabled.
        sync_dhcp_leases (bool): Whether DHCP lease sensor synchronization is enabled.
        sync_vpn (bool): Whether VPN sensor synchronization is enabled.
        sync_certificates (bool): Whether certificate sensor synchronization is enabled.
        sync_unbound_stats (bool): Whether Query Stats sensor synchronization is enabled.
        opnsense_client (object | None): Optional client exposed through the config entry runtime
            data.

    Returns:
        MockConfigEntry: Config entry with coordinator and optional client runtime data.
    """
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_TELEMETRY: sync_telemetry,
            CONF_SYNC_VNSTAT: sync_vnstat,
            CONF_SYNC_SPEEDTEST: sync_speedtest,
            CONF_SYNC_NUT: sync_nut,
            CONF_SYNC_SMART: sync_smart,
            CONF_SYNC_GATEWAYS: sync_gateways,
            CONF_SYNC_INTERFACES: sync_interfaces,
            CONF_SYNC_CARP: sync_carp,
            CONF_SYNC_DHCP_LEASES: sync_dhcp_leases,
            CONF_SYNC_VPN: sync_vpn,
            CONF_SYNC_CERTIFICATES: sync_certificates,
            CONF_SYNC_UNBOUND_STATS: sync_unbound_stats,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = coordinator_data
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    if opnsense_client is not None:
        setattr(entry.runtime_data, OPNSENSE_CLIENT, opnsense_client)
    return entry


def _setup_entry_with_all_syncs(
    state: dict, make_config_entry: Callable[..., MockConfigEntry]
) -> Any:
    """Set up a config entry with every sensor synchronization option enabled.

    Args:
        state (dict): Dictionary containing the initial coordinator state for the entry.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that builds config entries
            tailored for the test scenario.

    Returns:
        Any: Tuple containing the configured entry and its coordinator mock.
    """
    entry = make_config_entry()
    base = dict(entry.data)
    base.update(
        {
            CONF_SYNC_TELEMETRY: True,
            CONF_SYNC_VNSTAT: True,
            CONF_SYNC_SPEEDTEST: True,
            CONF_SYNC_NUT: True,
            CONF_SYNC_SMART: True,
            CONF_SYNC_CERTIFICATES: True,
            CONF_SYNC_VPN: True,
            CONF_SYNC_GATEWAYS: True,
            CONF_SYNC_INTERFACES: True,
            CONF_SYNC_CARP: True,
            CONF_SYNC_DHCP_LEASES: True,
        }
    )
    entry = make_config_entry(base)
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    setattr(entry.runtime_data, COORDINATOR, coord)
    return entry, coord


@pytest.mark.parametrize(
    ("state", "expected_key", "expected_name", "absent_classes"),
    [
        (
            {
                "telemetry": {"filesystems": [], "temps": {}},
                "interfaces": {},
                "gateways": {},
                "openvpn": {
                    "servers": {"server-uuid": {"description": "Remote Access", "status": "up"}}
                },
            },
            "openvpn.servers.server-uuid.status",
            "OpenVPN Server Remote Access status",
            (),
        ),
        (
            {
                "telemetry": {"filesystems": [], "temps": {}},
                "interfaces": {},
                "gateways": {"wan": {"status": "online", "delay": "12ms", "loss": "0%"}},
                "openvpn": {"servers": {}},
            },
            "gateway.wan.status",
            "Gateway wan status",
            (),
        ),
        (
            {
                "telemetry": {
                    "filesystems": ["not-a-filesystem"],
                    "temps": {"cpu": "not-a-temp"},
                },
                "interfaces": {"wan": "not-an-interface"},
                "gateways": {"wan": "not-a-gateway"},
                "openvpn": {"servers": {}},
            },
            None,
            None,
            (
                OPNsenseFilesystemSensor,
                OPNsenseTempSensor,
                OPNsenseInterfaceSensor,
                OPNsenseGatewaySensor,
            ),
        ),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_handles_partial_or_malformed_dynamic_sensor_payloads(
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    expected_key: str | None,
    expected_name: str | None,
    absent_classes: tuple[type[object], ...],
) -> None:
    """Partial or malformed dynamic sensor payloads should not block setup.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        expected_key (str | None): Expected description key selected by entity compilation.
        expected_name (str | None): Expected entity name asserted by the test.
        absent_classes (tuple[type[object], ...]): Entity classes expected to be absent from compilation.
    """
    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            entities (Iterable[Any]): Entities provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))

    assert any(isinstance(entity, OPNsenseStaticKeySensor) for entity in created)
    if expected_key is not None:
        matched = next(
            entity for entity in created if entity.entity_description.key == expected_key
        )
        assert matched.entity_description.name == expected_name
    for entity_class in absent_classes:
        assert not any(isinstance(entity, entity_class) for entity in created)


@pytest.mark.parametrize(
    ("state", "description"),
    [
        ({"openvpn": {}}, "Missing wireguard inventory"),
        ({"wireguard": {}, "openvpn": "bad"}, "Malformed wireguard inventory"),
        ({"wireguard": {}, "openvpn": {}}, "Missing ipsec inventory"),
        ({"wireguard": {}, "openvpn": {}, "ipsec": {"connections": {}}}, "Missing ipsec children"),
        ({"wireguard": {}, "openvpn": {}, "ipsec": "bad"}, "Malformed ipsec inventory"),
        (
            {
                "wireguard": {},
                "openvpn": {},
                "ipsec": {"connections": {"ike-1": "bad"}, "children": {}},
            },
            "Malformed ipsec connection row",
        ),
        (
            {
                "wireguard": {},
                "openvpn": {},
                "ipsec": {"connections": {}, "children": {"c1": "bad"}},
            },
            "Malformed ipsec child row",
        ),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_records_none_for_partial_vpn_inventory(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    description: str,
) -> None:
    """A valid VPN side alone must not mark sensor reconciliation complete.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        description (str): Scenario label used to identify the parameterized case.
    """
    config_entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_SPEEDTEST: False,
            CONF_SYNC_SMART: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_VPN: True,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_NUT: False,
            CONF_SYNC_LIVE_TRAFFIC: False,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    recorded: dict[str, Any] = {}

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: str | None = None,
    ) -> None:
        """Capture the desired-entity payload sent to reconciliation.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (str | None): Optional prefix of retained registry entries.
        """
        recorded["entities"] = entities

    monkeypatch.setattr(sensor_module, "record_desired_entities", capture)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    assert "entities" in recorded, description
    assert recorded["entities"] is None, description


@pytest.mark.parametrize(
    "wireguard",
    [{}, {"servers": {}, "clients": {}}],
    ids=["empty_mapping", "empty_wireguard_collections"],
)
@pytest.mark.asyncio
async def test_async_setup_entry_records_complete_vpn_inventory(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    wireguard: dict[str, Any],
) -> None:
    """A complete VPN inventory, including IPsec children, marks sensor reconciliation complete.

    Positive control for ``test_async_setup_entry_records_none_for_partial_vpn_inventory``.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        wireguard (dict[str, Any]): Authoritative empty WireGuard inventory.
    """
    config_entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_SPEEDTEST: False,
            CONF_SYNC_SMART: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_VPN: True,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_NUT: False,
            CONF_SYNC_LIVE_TRAFFIC: False,
            CONF_SYNC_UNBOUND_STATS: False,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = {
        "openvpn": {},
        "wireguard": wireguard,
        "ipsec": {"connections": {}, "children": {}},
    }
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    recorded: dict[str, Any] = {}

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: str | None = None,
    ) -> None:
        """Capture the desired-entity payload sent to reconciliation.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (str | None): Optional prefix of retained registry entries.
        """
        recorded["entities"] = entities

    monkeypatch.setattr(sensor_module, "record_desired_entities", capture)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    assert recorded["entities"] == []


@pytest.mark.parametrize(
    ("state", "sync_option", "expected_key"),
    [
        (
            {"vnstat": {"interfaces": {None: {}, "wan": {}}}},
            "sync_vnstat",
            "vnstat.wan.vnstat_today",
        ),
        (
            {"smart": [None, {"device": ""}, {"device": "nvme0"}], "smart_info": {}},
            "sync_smart",
            "smart.nvme0.temperature",
        ),
        (
            {"telemetry": {"filesystems": [None, {"mountpoint": "/"}], "temps": {}}},
            "sync_telemetry",
            "telemetry.filesystems.root",
        ),
        (
            {
                "telemetry": {
                    "filesystems": [],
                    "temps": {"bad": None, "cpu": {"temperature": 42}},
                }
            },
            "sync_telemetry",
            "telemetry.temps.cpu",
        ),
        (
            {"interfaces": {"bad": None, "wan": {"name": "WAN"}}},
            "sync_interfaces",
            "interface.wan.status",
        ),
        (
            {"gateways": {"bad": None, "wan": {"status": "online"}}},
            "sync_gateways",
            "gateway.wan.status",
        ),
        (
            {"carp": {"interfaces": [None, {"subnet": ""}, {"interface": "wan", "subnet": "1"}]}},
            "sync_carp",
            "carp.interface.wan.1",
        ),
        (
            {
                "openvpn": {"servers": {"bad": None, "good": {"status": "up"}}},
                "wireguard": {"clients": {}, "servers": {}},
            },
            "sync_vpn",
            "openvpn.servers.good.status",
        ),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_marks_malformed_sensor_rows_incomplete(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    sync_option: str,
    expected_key: str,
) -> None:
    """Malformed rows prevent reconciliation while valid sibling rows still compile.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        sync_option (str): Config option enabled for the entity-compilation scenario.
        expected_key (str): Expected description key selected by entity compilation.
    """
    config_entry = setup_sensor_reconciliation_entry(
        make_config_entry,
        coordinator_data=state,
        **{sync_option: True},
    )
    captured = capture_reconciled_desired_entities(monkeypatch)
    created: list[Any] = []

    await async_setup_entry(
        MagicMock(),
        config_entry,
        cast("AddEntitiesCallback", lambda entities, _=False: created.extend(entities)),
    )

    assert captured["entities"] is None
    assert expected_key in {entity.entity_description.key for entity in created}


@pytest.mark.asyncio
async def test_async_setup_entry_ignores_unconsumed_openvpn_client_rows(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """OpenVPN client rows do not affect sensor reconciliation or compilation.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = setup_sensor_reconciliation_entry(
        make_config_entry,
        coordinator_data={
            "openvpn": {"clients": {"bad": None}, "servers": {}},
            "wireguard": {"clients": {}, "servers": {}},
            "ipsec": {"connections": {}, "children": {}},
        },
        sync_vpn=True,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda entities, _=False: None)
    )

    assert captured["entities"] == []


@pytest.mark.parametrize(
    (
        "state",
        "sync_telemetry",
        "sync_vnstat",
        "sync_speedtest",
        "sync_smart",
        "sync_gateways",
        "sync_interfaces",
        "sync_carp",
        "sync_dhcp_leases",
        "sync_vpn",
        "expected",
    ),
    [
        # Gateway
        ({}, False, False, False, False, True, False, False, False, False, None),
        ({"gateways": {}}, False, False, False, False, True, False, False, False, False, []),
        # VPN
        ({}, False, False, False, False, False, False, False, False, True, None),
        (
            {"openvpn": {}, "wireguard": {}, "ipsec": {"children": {}}},
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            [],
        ),
        (
            {
                "openvpn": {"clients": {}, "servers": {}},
                "wireguard": {"clients": [], "servers": {}},
            },
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            None,
        ),
        (
            {
                "openvpn": {"clients": {}, "servers": {}},
                "wireguard": {"clients": {}, "servers": False},
            },
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            None,
        ),
        # vnStat
        ({}, False, True, False, False, False, False, False, False, False, None),
        ({"vnstat": {}}, False, True, False, False, False, False, False, False, False, []),
        (
            {"vnstat": {"interfaces": False}},
            False,
            True,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            None,
        ),
        # Speedtest
        ({}, False, False, True, False, False, False, False, False, False, []),
        ({"speedtest": {}}, False, False, True, False, False, False, False, False, False, []),
        # Telemetry
        ({}, True, False, False, False, False, False, False, False, False, None),
        (
            {
                "telemetry": {"filesystems": [], "temps": {}},
                "interfaces": {},
                "gateways": {},
                "openvpn": {"servers": {}},
            },
            True,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            "telemetry_authoritative_empty",
        ),
        # SMART
        ({"smart": []}, False, False, False, True, False, False, False, False, False, None),
        (
            {"smart": [], "smart_info": "bad"},
            False,
            False,
            False,
            True,
            False,
            False,
            False,
            False,
            False,
            None,
        ),
        (
            {"smart": [], "smart_info": {}},
            False,
            False,
            False,
            True,
            False,
            False,
            False,
            False,
            False,
            [],
        ),
        # CARP
        (
            {"carp": {"interfaces": "bad"}},
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            False,
            False,
            None,
        ),
        ({}, False, False, False, False, False, False, True, False, False, None),
        (
            {"carp": {"interfaces": []}},
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            False,
            False,
            "carp_authoritative_empty",
        ),
        # DHCP leases
        (
            {
                "dhcp_leases": {"leases": {"lan": []}},
            },
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            False,
            None,
        ),
        ({"dhcp_leases": {}}, False, False, False, False, False, False, False, True, False, None),
        (
            {"dhcp_leases": {"leases": {}, "lease_interfaces": {}}},
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            True,
            False,
            "dhcp_authoritative_empty",
        ),
    ],
    ids=[
        "missing_gateway_inventory",
        "empty_gateway_inventory",
        "missing_vpn_inventory",
        "empty_vpn_inventory",
        "incomplete_vpn_inventory_falsy_clients",
        "incomplete_vpn_inventory_falsy_servers",
        "missing_vnstat_inventory",
        "empty_vnstat_inventory",
        "incomplete_vnstat_inventory_falsy_interfaces",
        "missing_speedtest_inventory",
        "empty_speedtest_inventory",
        "missing_telemetry_inventory",
        "empty_telemetry_inventory",
        "incomplete_smart_inventory_missing_smart_info",
        "incomplete_smart_inventory_bad_smart_info",
        "empty_smart_inventory",
        "incomplete_carp_inventory_bad_interfaces",
        "missing_carp_inventory",
        "empty_carp_inventory",
        "incomplete_dhcp_lease_inventory_missing_leases",
        "incomplete_dhcp_lease_inventory_missing_dhcp_block",
        "empty_dhcp_lease_inventory",
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_records_none_or_authoritative_empty_for_inventory(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    sync_telemetry: bool,
    sync_vnstat: bool,
    sync_speedtest: bool,
    sync_smart: bool,
    sync_gateways: bool,
    sync_interfaces: bool,
    sync_carp: bool,
    sync_dhcp_leases: bool,
    sync_vpn: bool,
    expected: str | list[Any] | None,
) -> None:
    """Track missing vs authoritative-empty inventories across sensor sync payloads.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        sync_telemetry (bool): Whether telemetry sensor compilation is enabled.
        sync_vnstat (bool): Whether vnStat sensor compilation is enabled.
        sync_speedtest (bool): Whether Speedtest sensor compilation is enabled.
        sync_smart (bool): Whether SMART sensor compilation is enabled.
        sync_gateways (bool): Whether gateway sensor compilation is enabled.
        sync_interfaces (bool): Whether interface sensor compilation is enabled.
        sync_carp (bool): Whether CARP entity compilation is enabled.
        sync_dhcp_leases (bool): Whether DHCP lease sensor compilation is enabled.
        sync_vpn (bool): Whether VPN entity compilation is enabled.
        expected (str | list[Any] | None): Expected result asserted for the parameterized case.
    """
    config_entry = setup_sensor_reconciliation_entry(
        make_config_entry,
        coordinator_data=state,
        sync_telemetry=sync_telemetry,
        sync_vnstat=sync_vnstat,
        sync_speedtest=sync_speedtest,
        sync_smart=sync_smart,
        sync_gateways=sync_gateways,
        sync_interfaces=sync_interfaces,
        sync_carp=sync_carp,
        sync_dhcp_leases=sync_dhcp_leases,
        sync_vpn=sync_vpn,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    assert "entities" in captured
    entities = captured["entities"]
    if expected is None or expected == []:
        assert entities == expected
        return

    assert isinstance(entities, list)
    keys = {entity.entity_description.key for entity in entities}
    if expected == "telemetry_authoritative_empty":
        assert "telemetry.cpu.usage_total" in keys
        assert "telemetry.pfstate.used" in keys
        assert not any(key.startswith("telemetry.filesystems.") for key in keys)
        assert not any(key.startswith("telemetry.temps.") for key in keys)
        return
    if expected == "carp_authoritative_empty":
        assert keys == {"carp.status_summary"}
        return
    if expected == "dhcp_authoritative_empty":
        assert keys == {"dhcp_leases.all"}
        return
    pytest.fail(f"Unhandled expected marker: {expected}")


@pytest.mark.parametrize(
    ("client_methods", "expected"),
    [
        pytest.param(("get_smart",), [], id="supports_get_smart"),
        pytest.param((), None, id="missing_get_smart"),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_reconciles_smart_inventory_by_client_capability(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    client_methods: tuple[str, ...],
    expected: list[Any] | None,
) -> None:
    """SMART desired-entity reconciliation should reflect client smart capability.

    If the client supports ``get_smart``, smart entities reconcile as empty.
    If the client lacks ``get_smart``, smart entities reconcile as ``None``.

    Args:
        monkeypatch (pytest.MonkeyPatch): Monkeypatch fixture for capturing desired-entity calls.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a typed mock config
            entry.
        client_methods (tuple[str, ...]): Client method names exposed by ``spec`` on the mock.
        expected (list[Any] | None): Expected reconciled desired entities value from setup.
    """
    client = MagicMock(spec=list(client_methods))
    config_entry = setup_sensor_reconciliation_entry(
        make_config_entry,
        coordinator_data={"smart": [{"device": "nvme0"}]},
        sync_smart=True,
        opnsense_client=client,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    if expected is None:
        assert captured["entities"] is None
    else:
        assert captured["entities"] == expected


@pytest.mark.asyncio
async def test_async_setup_entry_records_none_when_smart_info_is_required(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sync remains incomplete when `get_smart_info` is supported but payload is missing.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    client = MagicMock(spec=["get_smart", "get_smart_info"])
    client.get_smart = MagicMock()
    client.get_smart_info = MagicMock()
    config_entry = setup_sensor_reconciliation_entry(
        make_config_entry,
        coordinator_data={"smart": [{"device": "nvme0"}]},
        sync_smart=True,
        opnsense_client=client,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    assert captured["entities"] is None


@pytest.mark.parametrize(
    ("compile_helper", "state"),
    [
        (sensor_module._compile_filesystem_sensors, []),
        (sensor_module._compile_filesystem_sensors, {"telemetry": {"filesystems": "bad"}}),
        (sensor_module._compile_interface_sensors, []),
        (sensor_module._compile_interface_sensors, {"interfaces": "bad"}),
        (sensor_module._compile_gateway_sensors, []),
        (sensor_module._compile_gateway_sensors, {"gateways": "bad"}),
        (sensor_module._compile_temperature_sensors, []),
        (sensor_module._compile_temperature_sensors, {"telemetry": {"temps": "bad"}}),
        (sensor_module._compile_dhcp_leases_sensors, []),
        (sensor_module._compile_vnstat_sensors, []),
    ],
)
async def test_dynamic_sensor_compile_helpers_skip_malformed_containers(
    make_config_entry: Callable[..., MockConfigEntry],
    compile_helper: Callable[
        [MockConfigEntry, OPNsenseDataUpdateCoordinator, Any],
        Any,
    ],
    state: Any,
) -> None:
    """Malformed dynamic sensor containers should compile to no entities.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        compile_helper (Callable[[MockConfigEntry, OPNsenseDataUpdateCoordinator, Any], Any]):
            Entity compiler exercised against malformed DHCP lease data.
        state (Any): Coordinator payload used for this test scenario.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    assert await compile_helper(entry, coordinator, state) == []


@pytest.mark.asyncio
async def test_compile_vpn_sensors_skips_malformed_containers(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed VPN setup containers should not produce any VPN sensors.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "openvpn": {"servers": {"empty-server": {}}},
        "wireguard": {
            "clients": "bad-clients",
            "servers": {"bad-server": "bad-server"},
        },
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_vpn_sensors(entry, coordinator, state)

    assert entities == []


async def test_dhcp_leases_compile_helper_uses_all_sensor_for_malformed_interfaces(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed DHCP lease interface containers should still create aggregate sensor.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {"dhcp_leases": {"lease_interfaces": "bad"}}
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_dhcp_leases_sensors(entry, coordinator, state)

    assert [entity.entity_description.key for entity in entities] == ["dhcp_leases.all"]


class _BadDHCPLeaseInterfaces(dict):
    """Mapping that raises when items() is queried."""

    def items(self) -> Never:  # type: ignore[override]
        """Raise when the compiler queries interface items.

        Returns:
            Never: No value because the test double always raises.

        Raises:
            RuntimeError: Always raised to simulate a failed interface lookup.
        """
        raise RuntimeError("items failure for test")


async def test_dhcp_leases_compile_helper_skips_on_items_failure(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """items() failures should be ignored but still produce the aggregate DHCP sensor.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "dhcp_leases": {
            "lease_interfaces": _BadDHCPLeaseInterfaces({"lan": "LAN", "wan": "WAN"}),
            "leases": {"lan": [{"address": "192.168.1.2"}], "wan": []},
        }
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_dhcp_leases_sensors(entry, coordinator, state)

    assert [entity.entity_description.key for entity in entities] == ["dhcp_leases.all"]


async def test_filesystem_compile_helper_skips_rows_without_mountpoint(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Filesystem rows without a usable mountpoint should not create entities.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "telemetry": {
            "filesystems": [
                {"used_pct": 42},
                {"mountpoint": "", "used_pct": 12},
            ]
        }
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    assert await sensor_module._compile_filesystem_sensors(entry, coordinator, state) == []


def test_filesystem_sensor_skips_malformed_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed filesystem rows should be skipped while reading a valid filesystem.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {
            "filesystems": [
                "bad-row",
                {
                    "mountpoint": "/",
                    "used_pct": 42,
                    "device": "/dev/sda1",
                    "type": "ext4",
                    "blocks": 1000,
                    "used": 420,
                    "available": 580,
                },
            ],
            "temps": {},
        },
        "interfaces": {},
    }
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = f"telemetry.filesystems.{slugify_filesystem_mountpoint('/')}"
    desc.name = "Filesystem Test"

    sensor = OPNsenseFilesystemSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.fs_root"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 42
    attrs = sensor.extra_state_attributes
    assert attrs is not None
    assert attrs.get("mountpoint") == "/"


def test_filesystem_sensor_handles_partial_matching_row(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Partial matching filesystem rows should not raise while updating state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {
            "filesystems": [
                {
                    "mountpoint": "/",
                    "used_pct": 42,
                },
            ],
            "temps": {},
        },
    }
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = f"telemetry.filesystems.{slugify_filesystem_mountpoint('/')}"
    desc.name = "Filesystem Test"

    sensor = OPNsenseFilesystemSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.fs_root"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 42
    assert sensor.extra_state_attributes == {"mountpoint": "/"}


@pytest.mark.asyncio
async def test_compile_and_handle_many_entities(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Compile a complex state and verify many sensor branches are handled.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {
            "filesystems": [
                {
                    "mountpoint": "/",
                    "used_pct": 5,
                    "device": "/dev/sda1",
                    "type": "ext4",
                    "blocks": 1000,
                    "used": 50,
                    "available": 950,
                },
                {
                    "mountpoint": "/var/log",
                    "used_pct": 12,
                    "device": "/dev/sdb1",
                    "type": "ext4",
                    "blocks": 2000,
                    "used": 240,
                    "available": 1760,
                },
            ],
            "temps": {"cpu": {"temperature": 55, "device_id": "cpu0"}},
            "cpu": {"usage_total": 10, "usage_1": 4, "usage_2": 6},
        },
        "interfaces": {
            "wan": {
                "name": "WAN",
                "inbytes_kilobytes_per_second": 1.2,
                "outbytes_kilobytes_per_second": 0.8,
                "inpkts_packets_per_second": 100,
                "status": "up",
                "interface": "wan0",
                "device": "eth0",
            },
            "lan": {
                "name": "LAN",
                "inbytes": 12345,
                "outpkts_packets_per_second": 50,
                "status": "down",
                "interface": "lan0",
                "device": "eth1",
            },
        },
        "gateways": {
            "gw1": {
                "name": "gw1",
                "delay": "15ms",
                "stddev": "1ms",
                "loss": "0%",
                "status": "online",
            }
        },
        "carp": {
            "interfaces": [
                {
                    "subnet": "192.0.2.1",
                    "status": "BACKUP",
                    "interface": "lan0",
                    "vhid": 2,
                    "advskew": 100,
                }
            ]
        },
        "openvpn": {
            "servers": {
                "s1": {"name": "ovpn1", "status": "up", "clients": [{"name": "c1", "status": "up"}]}
            }
        },
        "wireguard": {
            "servers": {
                "wg1": {
                    "name": "wg1",
                    "key_hash": "s1hash",
                    "interface": "wg1",
                    "status": "up",
                    "clients": [],
                }
            },
            "clients": {"c1": {"name": "c1", "key_hash": "c1hash", "enabled": True}},
        },
        "dhcp_leases": {
            "leases": {"lan": [{"address": "192.168.1.2", "hostname": "host1"}]},
            "lease_interfaces": {"lan": "LAN"},
        },
        "certificates": {"a": 1},
    }

    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)

    created: list = []

    async def run_setup() -> None:
        """Run setup."""

        def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
            """Add entities.

            Args:
                entities (Iterable[Any]): Entities provided by pytest or the test case.
                _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
            """
            created.extend(entities)

        await sensor_module.async_setup_entry(
            MagicMock(), entry, cast("AddEntitiesCallback", add_entities)
        )

    await run_setup()

    assert len(created) > 0

    failures: list[str] = []
    for i, ent in enumerate(created):
        ent.hass = MagicMock()
        ent.entity_id = f"sensor.test_{i}"
        object.__setattr__(ent, "async_write_ha_state", lambda: None)
        try:
            ent._handle_coordinator_update()
        except (
            TypeError,
            KeyError,
            ZeroDivisionError,
            AttributeError,
        ) as e:
            failures.append(
                f"entity={getattr(ent, 'entity_id', i)} type={type(e).__name__} msg={e!r}"
            )

    if failures:
        pytest.fail("Exceptions raised by entity handlers:\n" + "\n".join(failures))


@pytest.mark.asyncio
async def test_async_setup_entry_creates_entities(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """async_setup_entry should create sensor entities for available telemetry and interfaces.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "telemetry": {"filesystems": [], "temps": {}},
        "interfaces": {},
        "gateways": {},
    }
    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)

    created: list = []

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            ents (Iterable[Any]): Ents provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    assert created, "no entities created"
    assert any(isinstance(e, OPNsenseStaticKeySensor) for e in created)


@pytest.mark.asyncio
async def test_compile_nut_sensors_for_setup_exposes_core_metrics_and_status_attributes(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Verify NUT compilation exposes core metrics and raw status attributes.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates Home Assistant
            config entries.
    """
    state = {
        "nut_ups_status": {
            "status": {
                "ups.status": "OL",
                "battery.charge": "100",
                "ups.load": "12.5",
                "ups.model": "Example UPS",
            }
        }
    }
    entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "id", CONF_SYNC_NUT: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities, nut_complete = await sensor_module._compile_nut_sensors_for_setup(
        entry, coordinator, state
    )

    assert nut_complete is True

    assert len(entities) == 3
    assert all(isinstance(entity, OPNsenseNUTSensor) for entity in entities)
    assert all(
        entity.entity_description.entity_registry_enabled_default is False for entity in entities
    )
    entities_by_key = {entity.entity_description.key: entity for entity in entities}
    for entity in entities:
        entity.hass = MagicMock()
        entity.entity_id = f"sensor.{entity.entity_description.key.replace('.', '_')}"
        object.__setattr__(entity, "async_write_ha_state", lambda: None)
        entity._handle_coordinator_update()

    assert entities_by_key["nut.ups_status"].native_value == "OL"
    assert (
        entities_by_key["nut.ups_status"].extra_state_attributes
        == state["nut_ups_status"]["status"]
    )
    assert entities_by_key["nut.battery_charge"].native_value == 100.0
    assert entities_by_key["nut.ups_load"].native_value == 12.5
    assert all(entity.available for entity in entities)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("state", "expected_count", "expected_complete"),
    [
        pytest.param({}, 0, False, id="missing-nut-payload"),
        pytest.param({"nut_ups_status": "bad"}, 0, False, id="non-mapping-payload"),
        pytest.param({"nut_ups_status": {"status": "bad"}}, 0, False, id="non-mapping-status"),
        pytest.param({"nut_ups_status": {"foo": "bar"}}, 0, False, id="missing-status"),
        pytest.param({"nut_ups_status": {}}, 0, True, id="empty-payload-complete"),
        pytest.param({"nut_ups_status": {"status": {}}}, 0, True, id="empty-status-complete"),
        pytest.param(
            {
                "nut_ups_status": {
                    "status": {
                        "ups.status": "OL",
                        "battery.charge": "100",
                        "ups.load": "20",
                    }
                }
            },
            3,
            True,
            id="valid-status-maps-to-nut-sensors",
        ),
    ],
)
async def test_compile_nut_sensors_for_setup_reports_inventory_completeness(
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    expected_count: int,
    expected_complete: bool,
) -> None:
    """Verify NUT setup reports inventory completeness for each payload shape.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates Home Assistant
            config entries.
        state (dict[str, Any]): NUT coordinator state under test.
        expected_count (int): Number of sensor entities expected from ``state``.
        expected_complete (bool): Whether ``state`` is authoritative for reconciliation.
    """
    entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "id", CONF_SYNC_NUT: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities, nut_complete = await sensor_module._compile_nut_sensors_for_setup(
        entry, coordinator, state
    )

    assert nut_complete is expected_complete
    assert len(entities) == expected_count
    if expected_count:
        assert all(isinstance(entity, OPNsenseNUTSensor) for entity in entities)


@pytest.mark.parametrize(
    ("description_key", "state"),
    [
        pytest.param("nut.ups_status", {"nut_ups_status": "bad"}, id="malformed-status-mapping"),
        pytest.param(
            "nut.unknown",
            {"nut_ups_status": {"status": {"ups.status": "OL", "ups.load": "20"}}},
            id="unmapped-description-key",
        ),
        pytest.param(
            "nut.battery_charge",
            {"nut_ups_status": {"status": {"ups.status": "OL", "ups.load": "20"}}},
            id="missing-raw-metric",
        ),
        pytest.param(
            "nut.battery_charge",
            {"nut_ups_status": {"status": {"battery.charge": "unknown"}}},
            id="non-numeric-conversion-failure",
        ),
    ],
)
def test_nut_sensor_update_marked_unavailable_for_invalid_payload(
    make_config_entry: Callable[..., MockConfigEntry],
    description_key: str,
    state: dict[str, Any],
) -> None:
    """Verify invalid NUT sensor payloads make the sensor unavailable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates Home Assistant
            config entries.
        description_key (str): Sensor description key under test.
        state (dict[str, Any]): NUT coordinator state supplied to the sensor.
    """
    entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "id"})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    description = SensorEntityDescription(
        key=description_key,
        name="NUT Sensor",
    )
    sensor = OPNsenseNUTSensor(entry, coordinator, description)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.ups_nut"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.asyncio
async def test_compile_vpn_sensors_skips_empty_instances(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Empty VPN instances should be skipped during VPN sensor setup.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "openvpn": {"servers": {"server-uuid": {}}},
        "wireguard": {"clients": {}, "servers": {}},
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_vpn_sensors(entry, coordinator, state)

    assert entities == []


def test_filesystem_sensor_handles_partial_telemetry_row(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Filesystem sensor should tolerate partial telemetry rows and keep available state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {
            "filesystems": [
                {"mountpoint": "/", "used_pct": 12, "type": "ext4"},
            ],
            "temps": {},
        },
        "interfaces": {},
    }
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = f"telemetry.filesystems.{slugify_filesystem_mountpoint('/')}"
    desc.name = "Filesystem Test"

    sensor = OPNsenseFilesystemSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.fs_root"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 12
    attrs = sensor.extra_state_attributes
    assert attrs is not None
    assert attrs.get("mountpoint") == "/"
    assert attrs.get("type") == "ext4"
    assert "device" not in attrs


def test_filesystem_sensor_unavailable_when_used_percent_missing(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Filesystem sensor should become unavailable when the matched row lacks usage.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {
            "filesystems": [
                {"mountpoint": "/", "type": "ext4"},
            ],
            "temps": {},
        },
        "interfaces": {},
    }
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = state
    desc = MagicMock()
    desc.key = f"telemetry.filesystems.{slugify_filesystem_mountpoint('/')}"
    desc.name = "Filesystem Test"

    sensor = OPNsenseFilesystemSensor(
        config_entry=entry,
        coordinator=coord,
        entity_description=desc,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.fs_root"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.asyncio
async def test_async_setup_entry_creates_vnstat_sensors(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VnStat sensors should be created with expected state classes and values.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {"filesystems": [], "temps": {}},
        "interfaces": {
            "wan": {
                "name": "WAN",
                "device": "igc0",
                "interface": "wan",
            }
        },
        "vnstat": {
            "interfaces": {
                "igc0": {
                    "metrics": {
                        "vnstat_today": {"total_bytes": 1000, "rx_bytes": 700, "tx_bytes": 300},
                        "vnstat_this_month": {
                            "total_bytes": 2000,
                            "rx_bytes": 1200,
                            "tx_bytes": 800,
                        },
                        "vnstat_yesterday": {
                            "total_bytes": 900,
                            "rx_bytes": 600,
                            "tx_bytes": 300,
                        },
                        "vnstat_last_month": {
                            "total_bytes": 1500,
                            "rx_bytes": 800,
                            "tx_bytes": 700,
                        },
                        "vnstat_last_hour": {
                            "total_bytes": 50,
                            "rx_bytes": 30,
                            "tx_bytes": 20,
                        },
                    }
                }
            }
        },
    }
    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)

    created: list = []

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            ents (Iterable[Any]): Ents provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    key_to_entity = {
        e.entity_description.key: e for e in created if isinstance(e, OPNsenseVnstatSensor)
    }

    assert key_to_entity["vnstat.igc0.vnstat_today"].entity_description.state_class is (
        SensorStateClass.TOTAL_INCREASING
    )
    assert key_to_entity["vnstat.igc0.vnstat_this_month"].entity_description.state_class is (
        SensorStateClass.TOTAL_INCREASING
    )
    assert key_to_entity["vnstat.igc0.vnstat_yesterday"].entity_description.state_class is (
        SensorStateClass.MEASUREMENT
    )
    assert key_to_entity["vnstat.igc0.vnstat_last_month"].entity_description.state_class is (
        SensorStateClass.MEASUREMENT
    )
    assert key_to_entity["vnstat.igc0.vnstat_last_hour"].entity_description.state_class is (
        SensorStateClass.MEASUREMENT
    )
    assert key_to_entity["vnstat.igc0.vnstat_today"].entity_description.name == "vnStat: WAN: Today"
    assert (
        key_to_entity["vnstat.igc0.vnstat_last_month"].entity_description.name
        == "vnStat: WAN: Last Month"
    )

    for key in (
        "vnstat.igc0.vnstat_today",
        "vnstat.igc0.vnstat_this_month",
        "vnstat.igc0.vnstat_yesterday",
        "vnstat.igc0.vnstat_last_month",
        "vnstat.igc0.vnstat_last_hour",
    ):
        entity = key_to_entity[key]
        entity.hass = MagicMock()
        entity.entity_id = f"sensor.{entity.entity_description.key.replace('.', '_')}"
        object.__setattr__(entity, "async_write_ha_state", lambda: None)
        entity._handle_coordinator_update()
        assert entity.available is True

    today_entity = key_to_entity["vnstat.igc0.vnstat_today"]
    assert today_entity.native_value == 1000
    attrs = today_entity.extra_state_attributes
    assert attrs is not None
    assert attrs.get("rx_bytes") == 700
    assert attrs.get("tx_bytes") == 300
    assert key_to_entity["vnstat.igc0.vnstat_this_month"].native_value == 2000
    assert key_to_entity["vnstat.igc0.vnstat_yesterday"].native_value == 900
    assert key_to_entity["vnstat.igc0.vnstat_last_month"].native_value == 1500
    assert key_to_entity["vnstat.igc0.vnstat_last_hour"].native_value == 50


@pytest.mark.asyncio
async def test_async_setup_entry_skips_vnstat_sensors_when_no_interfaces(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """No vnStat entities should be created when vnStat interface payload is empty.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "telemetry": {"filesystems": [], "temps": {}},
        "interfaces": {"wan": {"name": "WAN", "device": "igc0", "interface": "wan"}},
        "vnstat": {"interfaces": {}},
    }
    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)

    created: list = []

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            ents (Iterable[Any]): Ents provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    assert not any(isinstance(e, OPNsenseVnstatSensor) for e in created)


@pytest.mark.asyncio
async def test_async_setup_entry_creates_speedtest_sensors(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Speedtest sensors should be created when speedtest data is available.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "speedtest": {
            "available": True,
            "last": {
                "download": {
                    "value": 836.05,
                    "date": "2026-03-14T03:09:45",
                    "server_id": "72800",
                    "server": "RippleFiber, Newark, NJ",
                    "url": "https://www.speedtest.net/result/c/abc",
                },
                "upload": {
                    "value": 832.97,
                    "date": "2026-03-14T03:09:45",
                    "server_id": "72800",
                    "server": "RippleFiber, Newark, NJ",
                    "url": "https://www.speedtest.net/result/c/abc",
                },
                "latency": {
                    "value": 4.0,
                    "date": "2026-03-14T03:09:45",
                    "server_id": "72800",
                    "server": "RippleFiber, Newark, NJ",
                    "url": "https://www.speedtest.net/result/c/abc",
                },
            },
            "average": {
                "download": {
                    "value": 723.83,
                    "min": 4.18,
                    "max": 942.02,
                    "oldest": "2023-01-22 00:29:00",
                    "youngest": "2026-03-14 03:09:45",
                    "samples": 10717,
                },
                "upload": {
                    "value": 706.7,
                    "min": 1.54,
                    "max": 890.32,
                    "oldest": "2023-01-22 00:29:00",
                    "youngest": "2026-03-14 03:09:45",
                    "samples": 10717,
                },
                "latency": {
                    "value": 13.42,
                    "min": 2.35,
                    "max": 1266.74,
                    "oldest": "2023-01-22 00:29:00",
                    "youngest": "2026-03-14 03:09:45",
                    "samples": 10717,
                },
            },
        }
    }

    entry = make_config_entry(
        {
            "device_unique_id": "id",
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: True,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)

    created: list = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            entities (Iterable[Any]): Entities provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    speedtest_entities = [e for e in created if isinstance(e, OPNsenseSpeedtestSensor)]
    assert len(speedtest_entities) == 6
    assert all(not e.entity_description.entity_registry_enabled_default for e in speedtest_entities)

    entities_by_key = {e.entity_description.key: e for e in speedtest_entities}
    for entity in speedtest_entities:
        entity.hass = MagicMock()
        entity.entity_id = f"sensor.{entity.entity_description.key.replace('.', '_')}"
        object.__setattr__(entity, "async_write_ha_state", lambda: None)
        entity._handle_coordinator_update()
        assert entity.available is True

    assert entities_by_key["speedtest.last.download"].native_value == 836.05
    download_attrs = entities_by_key["speedtest.last.download"].extra_state_attributes
    assert download_attrs is not None
    assert download_attrs["server_id"] == "72800"
    assert entities_by_key["speedtest.average.latency"].native_value == 13.42
    latency_attrs = entities_by_key["speedtest.average.latency"].extra_state_attributes
    assert latency_attrs is not None
    assert latency_attrs["samples"] == 10717


@pytest.mark.asyncio
async def test_generated_sensor_entity_contract(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Representative generated sensors should keep their entity-description contract.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    def assert_entity_description_fields(
        key: str,
        expected: dict[str, Any],
    ) -> None:
        """Assert a representative generated entity description contract.

        Args:
            key (str): Entity or payload key exercised by the parameterized case.
            expected (dict[str, Any]): Expected result asserted for the parameterized case.
        """
        description = entities_by_key[key].entity_description
        for field_name, expected_value in expected.items():
            assert getattr(description, field_name) == expected_value

    state = {
        "telemetry": {
            "filesystems": [{"mountpoint": "/", "used_pct": 5}],
            "temps": {"cpu": {"name": "CPU", "temperature": 55}},
        },
        "interfaces": {
            "wan": {"name": "WAN", "device": "igc0", "interface": "wan", "status": "up"},
        },
        "vnstat": {
            "interfaces": {
                "igc0": {
                    "metrics": {
                        "vnstat_today": {"total_bytes": 1000, "rx_bytes": 700, "tx_bytes": 300},
                        "vnstat_this_month": {
                            "total_bytes": 2000,
                            "rx_bytes": 1200,
                            "tx_bytes": 800,
                        },
                        "vnstat_yesterday": {"total_bytes": 900, "rx_bytes": 600, "tx_bytes": 300},
                        "vnstat_last_month": {
                            "total_bytes": 1500,
                            "rx_bytes": 800,
                            "tx_bytes": 700,
                        },
                        "vnstat_last_hour": {"total_bytes": 50, "rx_bytes": 30, "tx_bytes": 20},
                    }
                }
            }
        },
        "speedtest": {
            "available": True,
            "last": {
                "download": {"value": 836.05},
                "upload": {"value": 832.97},
                "latency": {"value": 4.0},
            },
            "average": {
                "download": {"value": 723.83},
                "upload": {"value": 706.7},
                "latency": {"value": 13.42},
            },
        },
        "smart": [{"device": "nvme0"}],
        "smart_info": {"nvme0": {"temperature": {"current": 37}}},
        "gateways": {"gw1": {"name": "WAN Gateway", "status": "online", "address": "203.0.113.1"}},
        "openvpn": {"servers": {"s1": {"name": "ovpn1", "status": "up", "connected_clients": 2}}},
        "wireguard": {
            "clients": {
                "c1": {"name": "wg-client-1", "key_hash": "c1hash", "connected_servers": 1}
            },
            "servers": {
                "wg1": {
                    "name": "wg-server-1",
                    "key_hash": "s1hash",
                    "interface": "wg1",
                    "status": "up",
                    "connected_clients": 1,
                }
            },
        },
        "dhcp_leases": {"leases": {"lan": []}, "lease_interfaces": {"lan": "LAN"}},
        "certificates": {"cert1": 1},
        "carp": {"interfaces": []},
    }
    entry, _coord = _setup_entry_with_all_syncs(state, make_config_entry)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Collect entities created during setup.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    entities_by_key: dict[str, Any] = {}
    for entity in created:
        key = entity.entity_description.key
        if key in entities_by_key:
            pytest.fail(f"duplicate entity key generated during setup: {key}")
        entities_by_key[key] = entity
    expected_contracts: dict[str, dict[str, Any]] = {
        "telemetry.filesystems.root": {
            "name": "Filesystem Used Percentage root",
            "native_unit_of_measurement": PERCENTAGE,
            "device_class": None,
            "state_class": SensorStateClass.MEASUREMENT,
            "entity_registry_enabled_default": True,
        },
        "vnstat.igc0.vnstat_today": {
            "name": "vnStat: WAN: Today",
            "device_class": SensorDeviceClass.DATA_SIZE,
            "state_class": SensorStateClass.TOTAL_INCREASING,
            "suggested_unit_of_measurement": UnitOfInformation.GIBIBYTES,
            "suggested_display_precision": 1,
            "entity_registry_enabled_default": False,
        },
        "speedtest.last.download": {
            "name": "Speedtest Last Download",
            "native_unit_of_measurement": UnitOfDataRate.MEGABITS_PER_SECOND,
            "device_class": SensorDeviceClass.DATA_RATE,
            "state_class": SensorStateClass.MEASUREMENT,
            "entity_registry_enabled_default": False,
        },
        "smart.nvme0.temperature": {
            "name": "SMART nvme0 Temperature",
            "native_unit_of_measurement": UnitOfTemperature.CELSIUS,
            "device_class": SensorDeviceClass.TEMPERATURE,
            "state_class": SensorStateClass.MEASUREMENT,
            "suggested_unit_of_measurement": UnitOfTemperature.CELSIUS,
            "suggested_display_precision": 1,
            "entity_registry_enabled_default": False,
        },
        "interface.wan.inbytes": {
            "name": "Interface WAN Traffic In Total",
            "native_unit_of_measurement": UnitOfInformation.BYTES,
            "device_class": SensorDeviceClass.DATA_SIZE,
            "state_class": SensorStateClass.TOTAL_INCREASING,
            "suggested_unit_of_measurement": UnitOfInformation.GIGABYTES,
            "suggested_display_precision": 1,
            "entity_registry_enabled_default": False,
        },
        "gateway.gw1.address": {
            "name": "Gateway WAN Gateway address",
            "native_unit_of_measurement": None,
            "device_class": None,
            "state_class": None,
            "entity_registry_enabled_default": False,
        },
        "openvpn.servers.s1.status": {
            "name": "OpenVPN Server ovpn1 status",
            "native_unit_of_measurement": None,
            "device_class": None,
            "state_class": None,
            "entity_registry_enabled_default": True,
        },
        "wireguard.clients.c1hash.connected_servers": {
            "name": "Wireguard Client wg-client-1 connected_servers",
            "native_unit_of_measurement": None,
            "device_class": None,
            "state_class": SensorStateClass.MEASUREMENT,
            "entity_registry_enabled_default": False,
        },
        "dhcp_leases.all": {
            "name": "DHCP Leases All",
            "native_unit_of_measurement": "leases",
            "device_class": None,
            "state_class": SensorStateClass.MEASUREMENT,
            "entity_registry_enabled_default": True,
        },
    }

    for key, expected in expected_contracts.items():
        assert_entity_description_fields(key, expected)

    interface_keys = {key for key in entities_by_key if key.startswith("interface.wan.")}
    assert interface_keys == {
        "interface.wan.status",
        "interface.wan.inerrs",
        "interface.wan.outerrs",
        "interface.wan.collisions",
        "interface.wan.inbytes",
        "interface.wan.inbytes_kilobytes_per_second",
        "interface.wan.outbytes",
        "interface.wan.outbytes_kilobytes_per_second",
        "interface.wan.inpkts",
        "interface.wan.inpkts_packets_per_second",
        "interface.wan.outpkts",
        "interface.wan.outpkts_packets_per_second",
    }

    gateway_keys = {key for key in entities_by_key if key.startswith("gateway.gw1.")}
    assert gateway_keys == {
        "gateway.gw1.status",
        "gateway.gw1.delay",
        "gateway.gw1.stddev",
        "gateway.gw1.loss",
        "gateway.gw1.address",
    }

    openvpn_server_keys = {key for key in entities_by_key if key.startswith("openvpn.servers.s1.")}
    assert openvpn_server_keys == {
        "openvpn.servers.s1.total_bytes_recv",
        "openvpn.servers.s1.total_bytes_sent",
        "openvpn.servers.s1.total_bytes_recv_kilobytes_per_second",
        "openvpn.servers.s1.total_bytes_sent_kilobytes_per_second",
        "openvpn.servers.s1.status",
        "openvpn.servers.s1.connected_clients",
    }

    wireguard_server_keys = {
        key for key in entities_by_key if key.startswith("wireguard.servers.s1hash_wg1.")
    }
    assert wireguard_server_keys == {
        "wireguard.servers.s1hash_wg1.total_bytes_recv",
        "wireguard.servers.s1hash_wg1.total_bytes_sent",
        "wireguard.servers.s1hash_wg1.total_bytes_recv_kilobytes_per_second",
        "wireguard.servers.s1hash_wg1.total_bytes_sent_kilobytes_per_second",
        "wireguard.servers.s1hash_wg1.status",
        "wireguard.servers.s1hash_wg1.connected_clients",
    }

    wireguard_client_keys = {
        key for key in entities_by_key if key.startswith("wireguard.clients.c1hash.")
    }
    assert wireguard_client_keys == {
        "wireguard.clients.c1hash.total_bytes_recv",
        "wireguard.clients.c1hash.total_bytes_sent",
        "wireguard.clients.c1hash.total_bytes_recv_kilobytes_per_second",
        "wireguard.clients.c1hash.total_bytes_sent_kilobytes_per_second",
        "wireguard.clients.c1hash.connected_servers",
    }


def _prepare_smart_sensor(entity: OPNsenseSmartSensor, entity_id: str | None = None) -> None:
    """Prepare a SMART sensor for direct coordinator update handling.

    Args:
        entity (OPNsenseSmartSensor): SMART sensor under test.
        entity_id (str | None): Optional entity ID override.
    """
    entity.hass = MagicMock()
    entity.entity_id = entity_id or f"sensor.{entity.entity_description.key.replace('.', '_')}"
    object.__setattr__(entity, "async_write_ha_state", lambda: None)


def _build_smart_sensor(
    make_config_entry: Callable[..., MockConfigEntry],
    state: Any,
    key: str,
    name: str = "SMART nvme0",
) -> OPNsenseSmartSensor:
    """Build a SMART sensor with coordinator data for direct update tests.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Test fixture factory for config entries.
        state (Any): Coordinator data payload.
        key (str): SMART entity description key.
        name (str): SMART entity description name.

    Returns:
        OPNsenseSmartSensor: Sensor prepared with coordinator data.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    desc = MagicMock()
    desc.key = key
    desc.name = name
    return OPNsenseSmartSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=desc,
    )


async def _async_setup_smart_entities(
    make_config_entry: Callable[..., MockConfigEntry],
    config: dict[str, Any],
    state: dict[str, Any],
) -> list[OPNsenseSmartSensor]:
    """Set up a config entry and return created SMART sensors.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Test fixture factory for config entries.
        config (dict[str, Any]): Config entry data.
        state (dict[str, Any]): Coordinator data payload.

    Returns:
        list[OPNsenseSmartSensor]: Created SMART sensors.
    """
    entry = make_config_entry({"device_unique_id": "id", **config})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            entities (Iterable[Any]): Entities provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    return [entity for entity in created if isinstance(entity, OPNsenseSmartSensor)]


@pytest.mark.asyncio
async def test_async_setup_entry_creates_disabled_smart_disk_sensors(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART temperature sensors should be created per device and disabled by default.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "smart": [
            {
                "device": "nvme0",
                "model": "Samsung SSD",
                "serial_number": "S123",
            },
            {
                "device": "ada0",
            },
            {"device": "da0"},
            "ignored",
            {"device": ""},
        ],
        "smart_info": {
            "nvme0": {"temperature": {"current": 37}},
            "ada0": {"temperature": {"current": 41}},
            "da0": {"temperature": {"current": 42.5}},
        },
    }
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: False,
            CONF_SYNC_SMART: True,
        },
        state,
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
        "smart.da0.temperature",
    }
    assert all(
        entity.entity_description.entity_registry_enabled_default is False
        for entity in smart_entities
    )

    key_to_entity = {entity.entity_description.key: entity for entity in smart_entities}
    nvme_temperature_entity = key_to_entity["smart.nvme0.temperature"]
    temperature_entity = key_to_entity["smart.ada0.temperature"]
    fallback_name_entity = key_to_entity["smart.da0.temperature"]
    for entity in (nvme_temperature_entity, temperature_entity):
        _prepare_smart_sensor(entity)
        entity._handle_coordinator_update()

    assert nvme_temperature_entity.available is True
    assert nvme_temperature_entity.native_value == 37
    assert nvme_temperature_entity.extra_state_attributes == {
        "device": "nvme0",
        "model": "Samsung SSD",
        "serial_number": "S123",
    }
    assert temperature_entity.available is True
    assert temperature_entity.native_value == 41
    _prepare_smart_sensor(fallback_name_entity, "sensor.smart_da0_temperature")
    fallback_name_entity._handle_coordinator_update()
    assert fallback_name_entity.available is True
    assert fallback_name_entity.native_value == 42.5
    assert fallback_name_entity.extra_state_attributes == {"device": "da0"}


@pytest.mark.asyncio
async def test_async_setup_entry_creates_smart_disk_sensors_by_default(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART disk sensors should use the shared granular sync default.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: False,
        },
        {
            "smart": [
                {
                    "device": "nvme0",
                }
            ],
            "smart_info": {"nvme0": {"temperature": {"current": 37}}},
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
    }


@pytest.mark.asyncio
async def test_async_setup_entry_creates_smart_disk_sensors_from_ident_only_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART temperature sensors should be compiled when rows provide `ident` only.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: False,
            CONF_SYNC_SMART: True,
        },
        {
            "smart": [{"ident": "SERIAL-ONLY"}],
            "smart_info": {"SERIAL-ONLY": {"temperature": {"current": 58}}},
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.serial_only.temperature",
    }
    entity = smart_entities[0]
    _prepare_smart_sensor(entity)
    entity._handle_coordinator_update()

    assert entity.available is True
    assert entity.native_value == 58
    assert entity.extra_state_attributes == {"ident": "SERIAL-ONLY"}


@pytest.mark.asyncio
async def test_async_setup_entry_creates_smart_temperature_sensors_from_smart_info(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART temperature sensors should use get_smart_info attribute data.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: False,
            CONF_SYNC_SMART: True,
        },
        {
            "smart": [
                {"device": "nvme0", "ident": "22384S808411"},
                {"device": "ada0", "ident": "SERIAL2"},
            ],
            "smart_info": {
                "nvme0": {"temperature": {"current": 71}},
                "ada0": {"temperature": {"current": 42}},
            },
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
    }

    temperature_entity = {entity.entity_description.key: entity for entity in smart_entities}[
        "smart.nvme0.temperature"
    ]
    _prepare_smart_sensor(temperature_entity, "sensor.smart_nvme0_temperature")
    temperature_entity._handle_coordinator_update()

    assert temperature_entity.available is True
    assert temperature_entity.native_value == 71
    assert temperature_entity.extra_state_attributes == {
        "device": "nvme0",
        "ident": "22384S808411",
    }


@pytest.mark.asyncio
async def test_async_setup_entry_keeps_smart_entities_when_smart_info_present_but_empty(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART entities should be created when `smart_info` exists and update to available.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {CONF_SYNC_SMART: True},
        {
            "smart": [
                {"device": "nvme0"},
                {"device": "ada0"},
            ],
            "smart_info": {},
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
    }

    for entity in smart_entities:
        _prepare_smart_sensor(entity)
        entity._handle_coordinator_update()
        assert entity.available is False

    for entity in smart_entities:
        entity.coordinator.data = {
            "smart": [
                {"device": "nvme0"},
                {"device": "ada0"},
            ],
            "smart_info": {
                "nvme0": {"temperature": {"current": 71}},
                "ada0": {"temperature": {"current": 42}},
            },
        }
        entity._handle_coordinator_update()

    assert {entity.available for entity in smart_entities} == {True}
    assert {entity.native_value for entity in smart_entities} == {71, 42}


@pytest.mark.asyncio
async def test_async_setup_entry_keeps_smart_entities_when_initial_smart_info_missing(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART temperature entities should still be created before attribute data arrives.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {CONF_SYNC_SMART: True},
        {
            "smart": [
                {"device": "nvme0"},
                {"device": "ada0"},
            ],
            "smart_info": {
                "ada0": {"temperature": {"current": 42}},
            },
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
    }


@pytest.mark.asyncio
async def test_async_setup_entry_skips_malformed_smart_values(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART temperature sensors should still be created for discovered devices.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    smart_entities = await _async_setup_smart_entities(
        make_config_entry,
        {CONF_SYNC_SMART: True},
        {
            "smart": [
                {"device": "nvme0"},
                {"device": "ada0"},
                {"device": "da0"},
            ],
            "smart_info": {
                "nvme0": {"temperature": []},
                "ada0": {"temperature": {}},
                "da0": {"temperature": {"current": 42}},
            },
        },
    )

    assert {entity.entity_description.key for entity in smart_entities} == {
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
        "smart.da0.temperature",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [[], {}, {"smart": {}}, {"smart": None}])
async def test_compile_smart_sensors_skips_invalid_state_shapes(
    state: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sensor compilation should ignore invalid coordinator state shapes.

    Args:
        state (Any): Coordinator payload used for this test scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry({"device_unique_id": "id", CONF_SYNC_SMART: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)

    entities = await sensor_module._compile_smart_sensors(entry, coordinator, state)

    assert entities == []


@pytest.mark.asyncio
async def test_compile_smart_sensors_creates_entities_when_smart_info_present(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sensor compilation should create entities when `smart_info` exists.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry({"device_unique_id": "id", CONF_SYNC_SMART: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)

    entities = await sensor_module._compile_smart_sensors(
        entry,
        coordinator,
        {"smart": [{"device": "nvme0"}], "smart_info": {}},
    )

    assert [entity.entity_description.key for entity in entities] == ["smart.nvme0.temperature"]


@pytest.mark.asyncio
async def test_compile_smart_sensors_skips_when_smart_info_key_missing(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sensor compilation should not run when `smart_info` state is absent.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry({"device_unique_id": "id", CONF_SYNC_SMART: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)

    entities = await sensor_module._compile_smart_sensors(
        entry,
        coordinator,
        {"smart": [{"device": "nvme0"}]},
    )

    assert entities == []


@pytest.mark.asyncio
async def test_compile_smart_sensors_keeps_entities_when_device_info_malformed(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sensor compilation should keep entities even before attribute data is usable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry({"device_unique_id": "id", CONF_SYNC_SMART: True})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)

    entities = await sensor_module._compile_smart_sensors(
        entry,
        coordinator,
        {
            "smart": [{"device": "nvme0"}, {"device": "ada0"}],
            "smart_info": {"nvme0": [], "ada0": {"temperature": {"current": 42}}},
        },
    )

    assert [entity.entity_description.key for entity in entities] == [
        "smart.nvme0.temperature",
        "smart.ada0.temperature",
    ]


@pytest.mark.parametrize(
    ("state", "key", "entity_id"),
    [
        pytest.param(
            {
                "smart": [{"device": "nvme0"}],
                "smart_info": {"nvme0": {"temperature": {"current": 37}}},
            },
            "smart.ada0.temperature",
            "sensor.smart_ada0_temperature",
            id="missing-device",
        ),
        pytest.param(
            {"smart": [{"device": "nvme0"}], "smart_info": {"nvme0": []}},
            "smart.nvme0.temperature",
            "sensor.smart_nvme0_temperature",
            id="malformed-device-info",
        ),
        pytest.param(
            {"smart": [{"device": "nvme0"}], "smart_info": {"nvme0": {}}},
            "smart.nvme0.temperature",
            "sensor.smart_nvme0_temperature",
            id="missing-property",
        ),
    ],
)
def test_smart_sensor_unavailable_when_device_or_property_missing(
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    key: str,
    entity_id: str,
) -> None:
    """SMART disk sensors should be unavailable when their row or field is absent.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator state used to construct the sensor.
        key (str): SMART sensor description key under test.
        entity_id (str): Entity ID used to initialize the sensor.
    """
    sensor = _build_smart_sensor(
        make_config_entry,
        state,
        key,
    )
    _prepare_smart_sensor(sensor, entity_id)
    sensor._handle_coordinator_update()
    assert sensor.available is False


def test_smart_sensor_strips_device_name_before_smart_info_lookup(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART disk sensors should normalize padded device names before lookup.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _build_smart_sensor(
        make_config_entry,
        {
            "smart": [{"device": " nvme0 "}],
            "smart_info": {"nvme0": {"temperature": {"current": 37}}},
        },
        "smart.nvme0.temperature",
    )
    _prepare_smart_sensor(sensor, "sensor.smart_nvme0_temperature")
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 37


def test_smart_sensor_uses_ident_when_device_missing(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART sensors should identify rows using `ident` when `device` is absent.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _build_smart_sensor(
        make_config_entry,
        {
            "smart": [{"ident": "SERIAL-ONLY"}],
            "smart_info": {"SERIAL-ONLY": {"temperature": {"current": 58}}},
        },
        "smart.serial_only.temperature",
    )
    _prepare_smart_sensor(sensor, "sensor.smart_serial_only_temperature")
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 58
    assert sensor.extra_state_attributes == {"ident": "SERIAL-ONLY"}


@pytest.mark.parametrize(
    ("state", "key"),
    [
        ([], "smart.nvme0.temperature"),
        ({"smart": {}}, "smart.nvme0.temperature"),
        ({"smart": []}, "smart.nvme0.temperature"),
        ({"smart": []}, "smart.nvme0.temperature.extra"),
        (
            {"smart": [{"device": "nvme0"}], "smart_info": {"nvme0": {"unknown": "value"}}},
            "smart.nvme0.unknown",
        ),
    ],
)
def test_smart_sensor_unavailable_when_state_or_key_invalid(
    state: dict[str, Any] | list[Any],
    key: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART disk sensors should be unavailable for invalid state and entity keys.

    Args:
        state (dict[str, Any] | list[Any]): Coordinator payload used for this test scenario.
        key (str): Entity or payload key exercised by the parameterized case.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _build_smart_sensor(make_config_entry, state, key)
    _prepare_smart_sensor(sensor, "sensor.smart_nvme0")
    sensor._handle_coordinator_update()

    assert sensor.available is False


def test_smart_sensor_finds_device_after_ignored_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART disk sensors should skip invalid rows while searching for a device.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _build_smart_sensor(
        make_config_entry,
        {
            "smart": [
                "ignored",
                {"device": ""},
                {"device": "nvme0"},
            ],
            "smart_info": {"nvme0": {"temperature": {"current": 37}}},
        },
        "smart.nvme0.temperature",
    )
    _prepare_smart_sensor(sensor, "sensor.smart_nvme0")
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 37


@pytest.mark.parametrize(
    "value",
    [
        [],
        {},
        False,
        {"current": False},
        {"current": "unknown"},
    ],
)
def test_smart_sensor_unavailable_when_property_malformed(
    value: object,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """SMART disk sensors should be unavailable for malformed values.

    Args:
        value (object): Raw coordinator value supplied to the sensor.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _build_smart_sensor(
        make_config_entry,
        {
            "smart": [{"device": "nvme0"}],
            "smart_info": {"nvme0": {"temperature": value}},
        },
        "smart.nvme0.temperature",
    )
    _prepare_smart_sensor(sensor, "sensor.smart_nvme0")
    sensor._handle_coordinator_update()

    assert sensor.available is False


@pytest.mark.parametrize(
    ("state", "key"),
    [
        ([], "speedtest.last.download"),
        ({"speedtest": {"last": {"download": {"value": 100}}}}, "speedtest.last"),
        ({"speedtest": {"last": {"download": 100}}}, "speedtest.last.download"),
        ({"speedtest": {"last": {"download": {"value": "bad"}}}}, "speedtest.last.download"),
    ],
)
def test_speedtest_sensor_unavailable_variants(
    state: dict[str, Any] | list[Any], key: str, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Speedtest sensors should be unavailable for malformed key/state/value variants.

    Args:
        state (dict[str, Any] | list[Any]): Coordinator payload used for this test scenario.
        key (str): Entity or payload key exercised by the parameterized case.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    description = MagicMock()
    description.key = key
    description.name = "Speedtest Sensor"

    sensor = OPNsenseSpeedtestSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=description,
    )
    sensor.hass = MagicMock()
    sensor.entity_id = f"sensor.{key.replace('.', '_')}"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()
    assert sensor.available is False


def test_speedtest_sensor_attribute_filtering(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Speedtest sensors should only include non-None attributes.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "speedtest": {
            "last": {
                "download": {
                    "value": 850.5,
                    "date": None,
                    "server_id": "10001",
                    "server": None,
                    "url": "https://example.test/result/1",
                }
            },
            "average": {
                "download": {
                    "value": 750.2,
                    "min": None,
                    "max": 901.3,
                    "oldest": None,
                    "youngest": "2026-03-14 03:09:45",
                    "samples": 0,
                }
            },
        }
    }

    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    last_description = MagicMock()
    last_description.key = "speedtest.last.download"
    last_description.name = "Speedtest Last Download"
    last_sensor = OPNsenseSpeedtestSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=last_description,
    )
    last_sensor.hass = MagicMock()
    last_sensor.entity_id = "sensor.speedtest_last_download"
    object.__setattr__(last_sensor, "async_write_ha_state", lambda: None)
    last_sensor._handle_coordinator_update()
    assert last_sensor.available is True
    assert last_sensor.extra_state_attributes == {
        "server_id": "10001",
        "url": "https://example.test/result/1",
    }

    average_description = MagicMock()
    average_description.key = "speedtest.average.download"
    average_description.name = "Speedtest Average Download"
    average_sensor = OPNsenseSpeedtestSensor(
        config_entry=entry,
        coordinator=coordinator,
        entity_description=average_description,
    )
    average_sensor.hass = MagicMock()
    average_sensor.entity_id = "sensor.speedtest_average_download"
    object.__setattr__(average_sensor, "async_write_ha_state", lambda: None)
    average_sensor._handle_coordinator_update()
    assert average_sensor.available is True
    assert average_sensor.extra_state_attributes == {
        "max": 901.3,
        "youngest": "2026-03-14 03:09:45",
        "samples": 0,
    }


@pytest.mark.asyncio
async def test_async_setup_entry_skips_speedtest_sensors_when_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Speedtest sensors should not be created when speedtest is unavailable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"speedtest": {"available": False}}
    entry = make_config_entry(
        {
            "device_unique_id": "id",
            CONF_SYNC_TELEMETRY: False,
            CONF_SYNC_VNSTAT: False,
            CONF_SYNC_CERTIFICATES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_GATEWAYS: False,
            CONF_SYNC_INTERFACES: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_DHCP_LEASES: False,
            CONF_SYNC_SPEEDTEST: True,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    setattr(entry.runtime_data, COORDINATOR, coordinator)

    created: list = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Add entities.

        Args:
            entities (Iterable[Any]): Entities provided by pytest or the test case.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(entities)

    await async_setup_entry(MagicMock(), entry, cast("AddEntitiesCallback", add_entities))
    assert not any(isinstance(e, OPNsenseSpeedtestSensor) for e in created)


@pytest.mark.asyncio
async def test_compile_interface_sensors_values_end(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Extra test to ensure interface sensors report expected numeric values.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "eth0": {
                "name": "eth0",
                "inbytes_kilobytes_per_second": 123,
                "inpkts_packets_per_second": 10,
                "inbytes": 2048,
                "inpkts": 100,
                "status": "up",
                "interface": "eth0",
                "device": "eth0",
            }
        }
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, state)
    assert any(e.entity_description.key.startswith("interface.eth0.") for e in entities)

    kb_entity = next(
        e for e in entities if e.entity_description.key.endswith("inbytes_kilobytes_per_second")
    )
    kb = OPNsenseInterfaceSensor(
        config_entry=entry, coordinator=coordinator, entity_description=kb_entity.entity_description
    )
    kb.hass = MagicMock()
    kb.entity_id = "sensor.eth0_inkb"
    object.__setattr__(kb, "async_write_ha_state", lambda: None)
    kb._handle_coordinator_update()
    assert kb.available is True
    assert kb.native_value == 123


@pytest.mark.asyncio
async def test_compile_interface_sensors_routes_rate_keys_to_live_traffic_coordinator_when_enabled(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Rate interface sensors should read from the live traffic coordinator when enabled.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    main_state = {
        "interfaces": {
            "eth0": {
                "name": "WAN",
                "status": "up",
                "inbytes_kilobytes_per_second": 11,
                "outbytes_kilobytes_per_second": 12,
                "inpkts_packets_per_second": 13,
                "outpkts_packets_per_second": 14,
            }
        }
    }
    live_state = {
        "interfaces": {
            "eth0": {
                "name": "WAN",
                "inbytes_kilobytes_per_second": 1.5,
                "outbytes_kilobytes_per_second": 2.5,
                "inpkts_packets_per_second": 3,
                "outpkts_packets_per_second": 4,
            }
        }
    }
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_INTERFACES: True,
            CONF_SYNC_LIVE_TRAFFIC: True,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = main_state
    live_traffic_coordinator = MagicMock(spec=OPNsenseLiveTrafficCoordinator)
    live_traffic_coordinator.data = live_state
    live_traffic_coordinator.last_update_success = True
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    entry.runtime_data.live_traffic_coordinator = live_traffic_coordinator

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, main_state)

    entities_by_key = {entity.entity_description.key: entity for entity in entities}

    for key, expected_value in (
        ("interface.eth0.inbytes_kilobytes_per_second", 1.5),
        ("interface.eth0.outbytes_kilobytes_per_second", 2.5),
        ("interface.eth0.inpkts_packets_per_second", 3),
        ("interface.eth0.outpkts_packets_per_second", 4),
    ):
        sensor = entities_by_key[key]
        sensor.hass = MagicMock()
        sensor.entity_id = f"sensor.{slugify(key)}"
        object.__setattr__(sensor, "async_write_ha_state", lambda: None)
        sensor._handle_coordinator_update()
        assert sensor.available is True
        assert sensor.native_value == expected_value


@pytest.mark.asyncio
async def test_compile_interface_sensors_routes_rate_keys_to_main_coordinator_when_live_disabled(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Rate interface sensors should stay on the main coordinator when live traffic is disabled.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "eth0": {
                "name": "WAN",
                "status": "up",
                "inbytes_kilobytes_per_second": 11,
                "outbytes_kilobytes_per_second": 12,
                "inpkts_packets_per_second": 13,
                "outpkts_packets_per_second": 14,
            }
        }
    }
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_INTERFACES: True,
            CONF_SYNC_LIVE_TRAFFIC: False,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    live_traffic_coordinator = MagicMock(spec=OPNsenseLiveTrafficCoordinator)
    live_traffic_coordinator.data = {"interfaces": {"eth0": {"inbytes_kilobytes_per_second": 1}}}
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    entry.runtime_data.live_traffic_coordinator = live_traffic_coordinator

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, state)
    entities_by_key = {entity.entity_description.key: entity for entity in entities}

    for key, expected_value in (
        ("interface.eth0.inbytes_kilobytes_per_second", 11),
        ("interface.eth0.outbytes_kilobytes_per_second", 12),
        ("interface.eth0.inpkts_packets_per_second", 13),
        ("interface.eth0.outpkts_packets_per_second", 14),
    ):
        sensor = entities_by_key[key]
        sensor.hass = MagicMock()
        sensor.entity_id = f"sensor.{slugify(key)}"
        object.__setattr__(sensor, "async_write_ha_state", lambda: None)
        sensor._handle_coordinator_update()
        assert sensor.native_value == expected_value


@pytest.mark.asyncio
async def test_compile_dotted_interface_rate_sensor_prefers_live_traffic_data_when_available(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Rate sensors for dotted interface names should read from live traffic when usable.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    main_state = {
        "interfaces": {
            "wan.vlan.100": {
                "name": "WAN VLAN 100",
                "status": "up",
                "inbytes_kilobytes_per_second": 10,
            }
        }
    }
    live_state = {
        "interfaces": {
            "wan.vlan.100": {
                "inbytes_kilobytes_per_second": 50,
            }
        }
    }
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_INTERFACES: True,
            CONF_SYNC_LIVE_TRAFFIC: True,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = main_state
    live_traffic_coordinator = MagicMock(spec=OPNsenseLiveTrafficCoordinator)
    live_traffic_coordinator.data = live_state
    live_traffic_coordinator.last_update_success = True
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    entry.runtime_data.live_traffic_coordinator = live_traffic_coordinator

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, main_state)
    rate_sensor = next(
        entity
        for entity in entities
        if entity.entity_description.key == "interface.wan.vlan.100.inbytes_kilobytes_per_second"
    )
    rate_sensor.hass = MagicMock()
    rate_sensor.entity_id = "sensor.wan_vlan_100_inbytes_kilobytes_per_second"
    object.__setattr__(rate_sensor, "async_write_ha_state", lambda: None)
    rate_sensor._handle_coordinator_update()

    assert rate_sensor.available is True
    assert rate_sensor.native_value == 50


@pytest.mark.asyncio
async def test_interface_rate_sensor_falls_back_when_live_traffic_is_unavailable(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Interface rate sensors should fall back to polling when live traffic fails.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "interfaces": {
            "eth0": {
                "name": "WAN",
                "inbytes_kilobytes_per_second": 10,
                "inbytes": 2048,
                "status": "up",
                "interface": "eth0",
                "device": "igc0",
            }
        }
    }
    entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_INTERFACES: True,
        }
    )
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state
    live_traffic_coordinator = MagicMock(spec=OPNsenseLiveTrafficCoordinator)
    live_traffic_coordinator.data = {"interfaces": {"eth0": {"inbytes_kilobytes_per_second": 20}}}
    live_traffic_coordinator.last_update_success = False
    setattr(entry.runtime_data, COORDINATOR, coordinator)
    entry.runtime_data.live_traffic_coordinator = live_traffic_coordinator

    entities = await sensor_module._compile_interface_sensors(entry, coordinator, state)
    rate_sensor = next(
        entity
        for entity in entities
        if entity.entity_description.key == "interface.eth0.inbytes_kilobytes_per_second"
    )
    non_rate_sensor = next(
        entity for entity in entities if entity.entity_description.key == "interface.eth0.status"
    )

    rate_sensor.hass = MagicMock()
    rate_sensor.entity_id = "sensor.eth0_inbytes_kilobytes_per_second"
    object.__setattr__(rate_sensor, "async_write_ha_state", lambda: None)
    non_rate_sensor.hass = MagicMock()
    non_rate_sensor.entity_id = "sensor.eth0_status"
    object.__setattr__(non_rate_sensor, "async_write_ha_state", lambda: None)

    rate_sensor._handle_coordinator_update()
    assert rate_sensor.available is True
    assert rate_sensor.native_value == 10
    non_rate_sensor._handle_coordinator_update()
    assert non_rate_sensor.available is True

    live_traffic_coordinator.last_update_success = True
    rate_sensor._handle_coordinator_update()
    assert rate_sensor.available is True
    assert rate_sensor.native_value == 20

    setattr(entry.runtime_data, OPNSENSE_CLIENT, MagicMock())
    await rate_sensor.async_added_to_hass()

    polling_listener = coordinator.async_add_listener.call_args.args[0]
    state["interfaces"]["eth0"]["inbytes_kilobytes_per_second"] = 30
    live_traffic_coordinator.last_update_success = False
    polling_listener()

    assert rate_sensor.available is True
    assert rate_sensor.native_value == 30


_IPSEC_CONNECTION_ROW: dict[str, Any] = {
    "uuid": "ike-1",
    "name": "Site A",
    "connected": True,
    "status": "connected",
    "version": "IKEv2",
    "local_addrs": "198.51.100.1",
    "remote_addrs": "203.0.113.5",
    "local_id": "",
    "remote_id": "",
    "routed": True,
    "install_time": 120,
    "total_bytes_recv": 1000,
    "total_bytes_sent": 2000,
    "total_packets_recv": 10,
    "total_packets_sent": 20,
}


@pytest.mark.asyncio
async def test_compile_vpn_sensors_builds_ipsec_connection_entities(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec connections compile into a status sensor plus the shared traffic sensors.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "openvpn": {"servers": {}},
        "wireguard": {"clients": {}, "servers": {}},
        "ipsec": {"connections": {"ike-1": dict(_IPSEC_CONNECTION_ROW)}},
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_vpn_sensors(entry, coordinator, state)

    keys = sorted(entity.entity_description.key for entity in entities)
    assert keys == [
        "ipsec.connections.ike-1.status",
        "ipsec.connections.ike-1.total_bytes_recv",
        "ipsec.connections.ike-1.total_bytes_recv_kilobytes_per_second",
        "ipsec.connections.ike-1.total_bytes_sent",
        "ipsec.connections.ike-1.total_bytes_sent_kilobytes_per_second",
    ]
    assert all(isinstance(entity, OPNsenseVPNSensor) for entity in entities)
    status_sensor = next(
        entity
        for entity in entities
        if entity.entity_description.key == "ipsec.connections.ike-1.status"
    )
    assert status_sensor.entity_description.name == "IPsec Connection Site A status"
    assert status_sensor.entity_description.entity_registry_enabled_default is True


_IPSEC_CHILD_ROW: dict[str, Any] = {
    "uuid": "child-1",
    "name": "Site A nets",
    "connection": "ike-1",
    "enabled": True,
    "connected": True,
    "status": "connected",
    "installed_sas": 2,
    "local_ts": "10.0.0.0/8",
    "remote_ts": "172.16.1.0/24,172.16.2.0/24",
    "active_local_ts": ["10.0.0.0/8"],
    "active_remote_ts": ["172.16.1.0/24"],
    "install_time": 20,
    "total_bytes_recv": 1000,
    "total_bytes_sent": 2000,
    "total_packets_recv": 10,
    "total_packets_sent": 20,
}


@pytest.mark.asyncio
async def test_compile_vpn_sensors_builds_ipsec_child_entities(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec children compile into a status sensor plus the shared traffic sensors.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state: dict[str, Any] = {
        "openvpn": {"servers": {}},
        "wireguard": {"clients": {}, "servers": {}},
        "ipsec": {"connections": {}, "children": {"child-1": dict(_IPSEC_CHILD_ROW)}},
    }
    entry = make_config_entry()
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    entities = await sensor_module._compile_vpn_sensors(entry, coordinator, state)

    keys = sorted(entity.entity_description.key for entity in entities)
    assert keys == [
        "ipsec.children.child-1.status",
        "ipsec.children.child-1.total_bytes_recv",
        "ipsec.children.child-1.total_bytes_recv_kilobytes_per_second",
        "ipsec.children.child-1.total_bytes_sent",
        "ipsec.children.child-1.total_bytes_sent_kilobytes_per_second",
    ]
    status_sensor = next(
        entity for entity in entities if entity.entity_description.key.endswith(".status")
    )
    assert status_sensor.entity_description.name == "IPsec Child Site A nets status"
    assert status_sensor.entity_description.entity_registry_enabled_default is True


@pytest.mark.parametrize(
    ("connected", "status", "expected_icon"),
    [
        (True, "connected", "mdi:check-network"),
        (False, "disconnected", "mdi:close-network-outline"),
    ],
)
def test_ipsec_child_status_sensor_exposes_selectors_and_icon(
    connected: bool,
    status: str,
    expected_icon: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec child status sensors expose configured and negotiated selectors.

    Args:
        connected (bool): Whether the child has an installed SA.
        status (str): Child status string reported by aiopnsense.
        expected_icon (str): Icon the sensor must expose for this state.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    row = dict(_IPSEC_CHILD_ROW, connected=connected, status=status)
    coord.data = {"ipsec": {"children": {"child-1": row}}}
    desc = MagicMock()
    desc.key = "ipsec.children.child-1.status"
    desc.name = "IPsec Child Site A nets status"
    desc.icon = "mdi:check-network"

    sensor = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.ipsec_child_site_a_nets_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.native_value == status
    assert sensor.icon == expected_icon
    attrs = sensor.extra_state_attributes
    assert attrs is not None
    assert attrs["connection"] == "ike-1"
    assert attrs["installed_sas"] == 2
    assert attrs["remote_ts"] == "172.16.1.0/24,172.16.2.0/24"
    assert attrs["active_remote_ts"] == ["172.16.1.0/24"]
    assert "total_bytes_recv" not in attrs


@pytest.mark.parametrize(
    ("row", "expected_value", "expected_attributes"),
    [
        (
            dict(_IPSEC_CONNECTION_ROW),
            "connected",
            {
                "uuid": "ike-1",
                "name": "Site A",
                "connected": True,
                "version": "IKEv2",
                "local_addrs": "198.51.100.1",
                "remote_addrs": "203.0.113.5",
                "local_id": "",
                "remote_id": "",
                "routed": True,
                "install_time": 120,
                "total_packets_recv": 10,
                "total_packets_sent": 20,
            },
        ),
        (
            {
                "uuid": "ike-1",
                "name": "Site A",
                "connected": False,
                "status": "disconnected",
                "install_time": None,
                "total_bytes_recv": 0,
                "total_bytes_sent": 0,
            },
            "disconnected",
            {"uuid": "ike-1", "name": "Site A", "connected": False},
        ),
    ],
)
def test_ipsec_connection_status_sensor_exposes_attributes(
    row: dict[str, Any],
    expected_value: str,
    expected_attributes: dict[str, Any],
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec status sensors expose the connection details without client rows.

    Args:
        row (dict[str, Any]): Normalized IPsec connection row from aiopnsense.
        expected_value (str): Expected sensor state.
        expected_attributes (dict[str, Any]): Attributes that must be present with these values.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"ipsec": {"connections": {"ike-1": row}}}
    desc = MagicMock()
    desc.key = "ipsec.connections.ike-1.status"
    desc.name = "IPsec Connection Site A status"

    sensor = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.ipsec_site_a_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == expected_value
    attrs = sensor.extra_state_attributes
    assert attrs is not None
    assert "clients" not in attrs
    for key, value in expected_attributes.items():
        assert attrs[key] == value
    # byte counters are separate sensors, not status attributes
    assert "total_bytes_recv" not in attrs


@pytest.mark.parametrize(
    ("connected", "status", "expected_icon"),
    [
        (True, "connected", "mdi:check-network"),
        (False, "disconnected", "mdi:close-network-outline"),
    ],
)
def test_ipsec_connection_status_sensor_icon_follows_state(
    connected: bool,
    status: str,
    expected_icon: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec status sensors show the connected icon only for connected tunnels.

    Args:
        connected (bool): Connection flag reported by aiopnsense.
        status (str): Connection status string reported by aiopnsense.
        expected_icon (str): Icon the sensor must expose for this state.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    row = dict(_IPSEC_CONNECTION_ROW, connected=connected, status=status)
    coord.data = {"ipsec": {"connections": {"ike-1": row}}}
    desc = MagicMock()
    desc.key = "ipsec.connections.ike-1.status"
    desc.name = "IPsec Connection Site A status"
    desc.icon = "mdi:check-network"

    sensor = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.ipsec_site_a_status"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.native_value == status
    assert sensor.icon == expected_icon


def test_ipsec_traffic_sensor_reads_counter(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """IPsec traffic sensors read the shared byte counter fields.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = make_config_entry()
    coord = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coord.data = {"ipsec": {"connections": {"ike-1": dict(_IPSEC_CONNECTION_ROW)}}}
    desc = MagicMock()
    desc.key = "ipsec.connections.ike-1.total_bytes_sent"
    desc.name = "IPsec Connection Site A total_bytes_sent"

    sensor = OPNsenseVPNSensor(config_entry=entry, coordinator=coord, entity_description=desc)
    sensor.hass = MagicMock()
    sensor.entity_id = "sensor.ipsec_site_a_total_bytes_sent"
    object.__setattr__(sensor, "async_write_ha_state", lambda: None)
    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == 2000
    assert sensor.extra_state_attributes == {"uuid": "ike-1", "name": "Site A"}


def test_build_vpn_sensor_description_names_ipsec_connections() -> None:
    """IPsec descriptions use the ``IPsec`` display name instead of ``Ipsec``."""
    description = sensor_module._build_vpn_sensor_description(
        "ipsec",
        "connections",
        "ike-1",
        "Site A",
        "status",
    )

    assert description.key == "ipsec.connections.ike-1.status"
    assert description.name == "IPsec Connection Site A status"
    assert description.icon == "mdi:check-network"


def test_vpn_sensor_rows_are_complete_rejects_malformed_ipsec_rows() -> None:
    """Malformed IPsec rows must block sensor reconciliation like other VPN rows."""
    complete_state: dict[str, Any] = {
        "openvpn": {"servers": {}},
        "wireguard": {"clients": {}, "servers": {}},
        "ipsec": {"connections": {"ike-1": dict(_IPSEC_CONNECTION_ROW)}},
    }
    assert sensor_module._vpn_sensor_rows_are_complete(complete_state) is True

    malformed_state: dict[str, Any] = {
        **complete_state,
        "ipsec": {"connections": {"ike-1": {}}},
    }
    assert sensor_module._vpn_sensor_rows_are_complete(malformed_state) is False

    malformed_child_state: dict[str, Any] = {
        **complete_state,
        "ipsec": {
            "connections": {"ike-1": dict(_IPSEC_CONNECTION_ROW)},
            "children": {"c1": "bad"},
        },
    }
    assert sensor_module._vpn_sensor_rows_are_complete(malformed_child_state) is False

    missing_state: dict[str, Any] = {
        "openvpn": {"servers": {}},
        "wireguard": {"clients": {}, "servers": {}},
    }
    assert sensor_module._vpn_sensor_rows_are_complete(missing_state) is True


QUERY_STATS_DATA = OPNsenseClient.QueryStats(
    last_minute=OPNsenseClient.BucketCounts(queries=60, blocked=6, dropped=1),
    last_24h=OPNsenseClient.BucketCounts(queries=8000, blocked=400, dropped=12),
    blocklist_size=250000,
    since=datetime(2026, 11, 19, 12, 0, tzinfo=UTC),
    top_domains=(
        OPNsenseClient.TopDomain(domain="example.com", count=50, percent=12.5, blocklist=None),
        OPNsenseClient.TopDomain(domain="example.org", count=20, percent=5.0, blocklist=None),
    ),
    top_blocked_domains=(
        OPNsenseClient.TopDomain(domain="ads.test", count=30, percent=60.0, blocklist="ads"),
    ),
)
QUERY_LOG_DATA = OPNsenseClient.QueryLog(
    entries=(
        OPNsenseClient.QueryLogEntry(
            time=datetime(2026, 11, 26, 14, 0, 5, tzinfo=UTC),
            client="laptop",
            domain="ads.test",
            action="Block",
            blocklist="ads",
            policy=None,
        ),
        OPNsenseClient.QueryLogEntry(
            time=datetime(2026, 11, 26, 13, 59, 0, tzinfo=UTC),
            client="10.0.0.5",
            domain="tracker.test",
            action="Block",
            blocklist="trackers",
            policy="default",
        ),
    )
)


def _query_stats_entry(
    make_config_entry: Callable[..., MockConfigEntry], data: Any
) -> MockConfigEntry:
    """Create a sensor entry with only Query Stats sync and a Query Stats coordinator.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        data (Any): Query Stats coordinator data.

    Returns:
        MockConfigEntry: Entry with main and Query Stats coordinators in runtime data.
    """
    entry = setup_sensor_reconciliation_entry(make_config_entry, {}, sync_unbound_stats=True)
    query_stats_coordinator = MagicMock(spec=OPNsenseQueryStatsCoordinator)
    query_stats_coordinator.data = data
    entry.runtime_data.query_stats_coordinator = query_stats_coordinator
    return entry


def _query_stats_keys(entities: Iterable[Any]) -> list[str]:
    """Return the description keys of Query Stats sensors.

    Args:
        entities (Iterable[Any]): Compiled sensor entities.

    Returns:
        list[str]: Keys of the Query Stats sensors, in order.
    """
    return [
        entity.entity_description.key
        for entity in entities
        if entity.entity_description.key.startswith("query_stats.")
    ]


ALL_QUERY_STATS_KEYS = [
    "query_stats.queries_per_minute",
    "query_stats.blocked_per_minute",
    "query_stats.dropped_per_minute",
    "query_stats.queries_24h",
    "query_stats.blocked_24h",
    "query_stats.dropped_24h",
    "query_stats.blocked_share_24h",
    "query_stats.blocklist_size",
    "query_stats.top_domain",
    "query_stats.top_blocked_domain",
    "query_stats.recently_blocked",
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "expected_keys", "complete"),
    [
        ({"stats": QUERY_STATS_DATA, "blocked": QUERY_LOG_DATA}, ALL_QUERY_STATS_KEYS, True),
        (
            {
                "stats": OPNsenseClient.QueryStats(absent="forbidden"),
                "blocked": OPNsenseClient.QueryLog(absent="forbidden"),
            },
            [],
            True,
        ),
        (
            {
                "stats": OPNsenseClient.QueryStats(absent="disabled"),
                "blocked": OPNsenseClient.QueryLog(absent="disabled"),
            },
            [],
            True,
        ),
        ({"stats": None, "blocked": QUERY_LOG_DATA}, ["query_stats.recently_blocked"], False),
        ({"stats": QUERY_STATS_DATA, "blocked": None}, ALL_QUERY_STATS_KEYS[:-1], False),
        (None, [], False),
    ],
    ids=["data", "forbidden", "disabled", "stats-failed", "blocked-failed", "no-refresh"],
)
async def test_async_setup_entry_creates_query_stats_sensors_from_first_read(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    data: Any,
    expected_keys: list[str],
    complete: bool,
) -> None:
    """Query Stats sensors exist only for reads with data; a failed read leaves inventory open.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        data (Any): Query Stats coordinator data from the first refresh.
        expected_keys (list[str]): Sensor keys expected to be created.
        complete (bool): Whether the sensor inventory is complete.
    """
    entry = _query_stats_entry(make_config_entry, data)
    captured = capture_reconciled_desired_entities(monkeypatch)
    added: list[Any] = []

    await async_setup_entry(
        MagicMock(), entry, cast("AddEntitiesCallback", lambda ents, _=False: added.extend(ents))
    )

    assert _query_stats_keys(added) == expected_keys
    assert not any(
        entity.entity_description.entity_registry_enabled_default
        for entity in added
        if entity.entity_description.key.startswith("query_stats.")
    )
    assert (captured["entities"] is not None) is complete


@pytest.mark.asyncio
async def test_async_setup_entry_skips_query_stats_sensors_when_not_synced(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """With Query Stats sync off, no Query Stats sensors are created.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    entry = setup_sensor_reconciliation_entry(make_config_entry, {})
    entry.runtime_data.query_stats_coordinator = None
    captured = capture_reconciled_desired_entities(monkeypatch)
    added: list[Any] = []

    await async_setup_entry(
        MagicMock(), entry, cast("AddEntitiesCallback", lambda ents, _=False: added.extend(ents))
    )

    assert _query_stats_keys(added) == []
    assert captured["entities"] == []


def _query_stats_sensor(
    make_config_entry: Callable[..., MockConfigEntry], data: Any, key: str
) -> Any:
    """Create one Query Stats sensor bound to a coordinator with the given data.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        data (Any): Query Stats coordinator data.
        key (str): Sensor description key.

    Returns:
        Any: The sensor with state writes stubbed.
    """
    entry = _query_stats_entry(make_config_entry, data)
    coordinator = entry.runtime_data.query_stats_coordinator
    if key == sensor_module.RECENTLY_BLOCKED_SENSOR.key:
        sensor: Any = sensor_module.OPNsenseRecentlyBlockedSensor(
            config_entry=entry,
            coordinator=coordinator,
            entity_description=sensor_module.RECENTLY_BLOCKED_SENSOR,
        )
    else:
        description = next(d for d in sensor_module.QUERY_STATS_SENSORS if d.key == key)
        sensor = sensor_module.OPNsenseQueryStatsSensor(
            config_entry=entry, coordinator=coordinator, entity_description=description
        )
    stub_async_write_ha_state(sensor)
    return sensor


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("query_stats.queries_per_minute", 60),
        ("query_stats.blocked_per_minute", 6),
        ("query_stats.dropped_per_minute", 1),
        ("query_stats.queries_24h", 8000),
        ("query_stats.blocked_24h", 400),
        ("query_stats.dropped_24h", 12),
        ("query_stats.blocked_share_24h", 5.0),
        ("query_stats.blocklist_size", 250000),
        ("query_stats.top_domain", "example.com"),
        ("query_stats.top_blocked_domain", "ads.test"),
    ],
)
def test_query_stats_sensor_reports_value(
    make_config_entry: Callable[..., MockConfigEntry], key: str, expected: Any
) -> None:
    """Each Query Stats sensor reports its value from Query Stats.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        key (str): Sensor description key.
        expected (Any): Expected native value.
    """
    sensor = _query_stats_sensor(
        make_config_entry, {"stats": QUERY_STATS_DATA, "blocked": QUERY_LOG_DATA}, key
    )

    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == expected


def test_query_stats_top_domain_sensors_report_domains_unrecorded(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Top-domain sensors list every domain and the Retention Window start, kept out of history.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    data = {"stats": QUERY_STATS_DATA, "blocked": QUERY_LOG_DATA}
    top = _query_stats_sensor(make_config_entry, data, "query_stats.top_domain")
    blocked = _query_stats_sensor(make_config_entry, data, "query_stats.top_blocked_domain")

    top._handle_coordinator_update()
    blocked._handle_coordinator_update()

    assert top.extra_state_attributes == {
        "domains": [
            {"domain": "example.com", "count": 50, "percent": 12.5},
            {"domain": "example.org", "count": 20, "percent": 5.0},
        ],
        "since": "2026-11-19T12:00:00+00:00",
    }
    assert blocked.extra_state_attributes["domains"] == [
        {"domain": "ads.test", "count": 30, "percent": 60.0, "blocklist": "ads"}
    ]


@pytest.mark.parametrize(
    "key",
    ["query_stats.queries_per_minute", "query_stats.blocked_share_24h", "query_stats.top_domain"],
)
def test_query_stats_sensor_is_unknown_without_value(
    make_config_entry: Callable[..., MockConfigEntry], key: str
) -> None:
    """A sensor whose value is missing from data stays available with an unknown state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        key (str): Sensor description key.
    """
    stats = OPNsenseClient.QueryStats(
        last_24h=OPNsenseClient.BucketCounts(queries=0, blocked=0, dropped=0)
    )
    sensor = _query_stats_sensor(make_config_entry, {"stats": stats, "blocked": None}, key)

    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value is None


@pytest.mark.parametrize(
    "data",
    [
        {"stats": None, "blocked": None},
        {
            "stats": OPNsenseClient.QueryStats(absent="disabled"),
            "blocked": OPNsenseClient.QueryLog(absent="disabled"),
        },
        None,
    ],
    ids=["read-failed", "disabled-later", "no-data"],
)
@pytest.mark.parametrize(
    "key",
    ["query_stats.queries_per_minute", "query_stats.top_domain", "query_stats.recently_blocked"],
)
def test_query_stats_sensors_unavailable_without_data(
    make_config_entry: Callable[..., MockConfigEntry], data: Any, key: str
) -> None:
    """A failed or absent read marks existing sensors unavailable and clears attributes.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        data (Any): Query Stats coordinator data after the update.
        key (str): Sensor description key.
    """
    sensor = _query_stats_sensor(
        make_config_entry, {"stats": QUERY_STATS_DATA, "blocked": QUERY_LOG_DATA}, key
    )
    sensor._handle_coordinator_update()
    assert sensor.available is True

    sensor.coordinator.data = data
    sensor._handle_coordinator_update()

    assert sensor.available is False
    assert sensor.extra_state_attributes == {}


def test_recently_blocked_sensor_reports_latest_block_and_rows(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """The recently blocked sensor reports the newest Blocked time and every row.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _query_stats_sensor(
        make_config_entry,
        {"stats": QUERY_STATS_DATA, "blocked": QUERY_LOG_DATA},
        "query_stats.recently_blocked",
    )

    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value == datetime(2026, 11, 26, 14, 0, 5, tzinfo=UTC)
    assert sensor.extra_state_attributes == {
        "rows": [
            {
                "time": "2026-11-26T14:00:05+00:00",
                "client": "laptop",
                "domain": "ads.test",
                "action": "Block",
                "blocklist": "ads",
                "policy": None,
            },
            {
                "time": "2026-11-26T13:59:00+00:00",
                "client": "10.0.0.5",
                "domain": "tracker.test",
                "action": "Block",
                "blocklist": "trackers",
                "policy": "default",
            },
        ]
    }


def test_recently_blocked_sensor_is_unknown_when_nothing_blocked(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """With no Blocked queries, the recently blocked sensor is available with an unknown state.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    sensor = _query_stats_sensor(
        make_config_entry,
        {"stats": QUERY_STATS_DATA, "blocked": OPNsenseClient.QueryLog()},
        "query_stats.recently_blocked",
    )

    sensor._handle_coordinator_update()

    assert sensor.available is True
    assert sensor.native_value is None
    assert sensor.extra_state_attributes == {"rows": []}
