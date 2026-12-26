"""Unit tests for switch entities and helpers in the hass-opnsense integration.

These tests validate switch compilation helpers, entity behavior, and
async setup flows for the integration's switch platform.
"""

import asyncio
from collections.abc import Callable, Iterable, Mapping, MutableMapping
import contextlib
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

from homeassistant.components.switch import SwitchEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity_platform import AddEntitiesCallback
import pytest

from custom_components.opnsense import switch as switch_mod
from custom_components.opnsense.const import (
    ATTR_UNBOUND_BLOCKLIST,
    CONF_DEVICE_UNIQUE_ID,
    CONF_SYNC_CARP,
    CONF_SYNC_FIREWALL_AND_NAT,
    CONF_SYNC_SERVICES,
    CONF_SYNC_UNBOUND,
    CONF_SYNC_VPN,
    COORDINATOR,
    DOMAIN,
)
from custom_components.opnsense.coordinator import OPNsenseDataUpdateCoordinator
from custom_components.opnsense.repair_reconciliation import RepairMarker, RepairReconciliation
from custom_components.opnsense.switch import (
    OPNsenseCarpMaintenanceSwitch,
    OPNsenseFirewallRuleSwitch,
    OPNsenseNATRuleSwitch,
    OPNsenseServiceSwitch,
    OPNsenseUnboundBlocklistSwitch,
    OPNsenseUnboundBlocklistSwitchLegacy,
    OPNsenseVPNSwitch,
    _compile_carp_maintenance_switch,
    _compile_firewall_rules_switches,
    _compile_nat_destination_rules_switches,
    _compile_nat_npt_rules_switches,
    _compile_nat_one_to_one_rules_switches,
    _compile_nat_source_rules_switches,
    _compile_service_switches,
    _compile_unbound_switches,
    _compile_vpn_switches,
)
from tests.common import MockConfigEntry
from tests.utilities import stub_async_write_ha_state


def make_coord(data: Any) -> Any:
    """Create a MagicMock that behaves like an OPNsenseDataUpdateCoordinator for tests.

    Returns:
        Any: Mock coordinator configured with the supplied payload.

    Args:
        data (Any): Input data used to build the test object.
    """
    m = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    m.data = data
    m.async_request_refresh = AsyncMock()
    return m


def make_carp_config_entry(
    make_config_entry: Callable[..., MockConfigEntry],
    coordinator: Any,
    data: dict[str, Any] | None = None,
) -> MockConfigEntry:
    """Create a config entry with CARP test coordinator runtime data.

    Returns:
        MockConfigEntry: Config entry wired to the test coordinator.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        coordinator (Any): Mock coordinator supplying entity data and client behavior.
        data (dict[str, Any] | None): Input data used to build the test object.
    """
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", **(data or {})},
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    return config_entry


def make_carp_maintenance_switch(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    coordinator: Any,
) -> OPNsenseCarpMaintenanceSwitch:
    """Create a CARP maintenance switch entity for tests.

    Returns:
        OPNsenseCarpMaintenanceSwitch: CARP maintenance entity bound to the test entry.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        coordinator (Any): Mock coordinator supplying entity data and client behavior.
    """
    config_entry = make_carp_config_entry(make_config_entry, coordinator)
    entity = OPNsenseCarpMaintenanceSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(
            key="carp.maintenance_mode",
            name="CARP Persistent Maintenance Mode",
        ),
    )
    entity.hass = ph_hass
    entity.entity_id = "switch.carp_maintenance_mode"
    stub_async_write_ha_state(entity)
    return entity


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
        preserve_prefix: tuple[str, ...] | None = None,
    ) -> None:
        """Capture entities passed to ``record_desired_entities``.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (tuple[str, ...] | None): Prefixes of retained registry entries.
        """
        captured["entities"] = entities

    monkeypatch.setattr(switch_mod, "record_desired_entities", capture)
    return captured


def setup_switch_reconciliation_entry(
    make_config_entry: Callable[..., MockConfigEntry],
    coordinator: Any,
    *,
    sync_firewall_and_nat: bool = False,
    sync_services: bool = False,
    sync_vpn: bool = False,
    sync_carp: bool = False,
    sync_unbound: bool = False,
) -> MockConfigEntry:
    """Create a switch test entry with coordinator/runtime pre-wired.

    Returns:
        MockConfigEntry: Config entry wired to the test coordinator.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        coordinator (Any): Mock coordinator supplying entity data and client behavior.
        sync_firewall_and_nat (bool): Whether firewall and NAT switch compilation is enabled.
        sync_services (bool): Whether service switch compilation is enabled.
        sync_vpn (bool): Whether VPN entity compilation is enabled.
        sync_carp (bool): Whether CARP entity compilation is enabled.
        sync_unbound (bool): Whether Unbound entity compilation is enabled.
    """
    config_entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_FIREWALL_AND_NAT: sync_firewall_and_nat,
            CONF_SYNC_SERVICES: sync_services,
            CONF_SYNC_VPN: sync_vpn,
            CONF_SYNC_CARP: sync_carp,
            CONF_SYNC_UNBOUND: sync_unbound,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    return config_entry


@pytest.mark.parametrize(
    ("state", "sync_firewall_and_nat", "sync_services", "sync_vpn", "sync_unbound", "expected"),
    [
        ({}, False, True, False, False, None),
        ({"services": []}, False, True, False, False, []),
        ({"services": {}}, False, True, False, False, None),
        ({}, True, False, False, False, None),
        ({"firewall": {}}, True, False, False, False, None),
        (
            {"firewall": {"rules": {"r1": {"uuid": "r1", "description": "r1"}}}},
            True,
            False,
            False,
            False,
            None,
        ),
        ({"firewall": None}, True, False, False, False, None),
        ({"firewall": {"nat": []}}, True, False, False, False, None),
        ({}, False, False, True, False, None),
        ({"openvpn": {}, "wireguard": {}, "ipsec": {}}, False, False, True, False, []),
        (
            {"openvpn": {}, "wireguard": {"servers": {}, "clients": {}}, "ipsec": {}},
            False,
            False,
            True,
            False,
            [],
        ),
        ({}, False, False, False, True, None),
        ({"unbound_blocklist": {}}, False, False, False, True, []),
        ({"unbound_blocklist": {"legacy": {}}}, False, False, False, True, []),
        ({"unbound_blocklist": {"legacy": None}}, False, False, False, True, []),
    ],
    ids=[
        "missing_service",
        "empty_service",
        "malformed_service",
        "missing_firewall",
        "empty_firewall",
        "partial_firewall-without-nat",
        "unavailable_firewall",
        "malformed_firewall_nat",
        "missing_vpn",
        "empty_vpn",
        "empty_wireguard_collections",
        "missing_unbound",
        "empty_unbound",
        "empty_legacy_unbound",
        "empty_scalar_legacy_unbound",
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_records_none_or_authoritative_empty_for_inventory(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    sync_firewall_and_nat: bool,
    sync_services: bool,
    sync_vpn: bool,
    sync_unbound: bool,
    expected: Any,
) -> None:
    """Track missing vs authoritative-empty inventories across switch sync payloads.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        sync_firewall_and_nat (bool): Whether firewall and NAT switch compilation is enabled.
        sync_services (bool): Whether service switch compilation is enabled.
        sync_vpn (bool): Whether VPN entity compilation is enabled.
        sync_unbound (bool): Whether Unbound entity compilation is enabled.
        expected (Any): Expected result asserted for the parameterized case.
    """
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=make_coord(state),
        sync_firewall_and_nat=sync_firewall_and_nat,
        sync_services=sync_services,
        sync_vpn=sync_vpn,
        sync_unbound=sync_unbound,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await switch_mod.async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda ents, _=False: None)
    )
    assert "entities" in captured
    assert captured["entities"] == expected


@pytest.mark.parametrize(
    ("state", "description"),
    [
        (
            {"openvpn": {"clients": {"client-uuid": {"enabled": True}}}},
            "Missing wireguard inventory",
        ),
        (
            {
                "openvpn": {"clients": {"client-uuid": {"enabled": True}}},
                "wireguard": "bad-wireguard",
            },
            "Malformed wireguard inventory",
        ),
        (
            {
                "openvpn": {"clients": {"client-uuid": {"enabled": True}}},
                "wireguard": {},
            },
            "Missing ipsec inventory",
        ),
        (
            {
                "openvpn": {"clients": {"client-uuid": {"enabled": True}}},
                "wireguard": {},
                "ipsec": {"connections": {"ike-1": {"name": "Site A", "status": "connected"}}},
            },
            "IPsec connection without enabled state",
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
    """A valid VPN side alone must not mark switch reconciliation complete.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        description (str): Scenario label used to identify the parameterized case.
    """
    coordinator = make_coord(state)
    config_entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: True,
            CONF_SYNC_CARP: False,
            CONF_SYNC_UNBOUND: False,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    created: list[Any] = []
    recorded: dict[str, Any] = {}

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: tuple[str, ...] | None = None,
    ) -> None:
        """Capture the desired-entity payload sent to reconciliation.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (tuple[str, ...] | None): Prefixes of retained registry entries.
        """
        recorded["entities"] = entities

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture switch entities emitted by setup.

        Args:
            ents (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    monkeypatch.setattr(switch_mod, "record_desired_entities", capture)

    await switch_mod.async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities)
    )
    assert "entities" in recorded, description
    assert recorded["entities"] is None, description
    assert created
    keys = {entity.entity_description.key for entity in created}
    assert keys == {"openvpn.clients.client-uuid"}, description


def test_vpn_switch_rows_are_complete_defaults_and_rejects_falsy_rows() -> None:
    """VPN switch completeness should default missing groups to {} and reject falsy rows."""
    assert (
        switch_mod._vpn_switch_rows_are_complete(
            {
                "openvpn": {"clients": {}, "servers": {}},
                "wireguard": {"clients": {}, "servers": {}},
            }
        )
        is True
    )
    assert (
        switch_mod._vpn_switch_rows_are_complete(
            {
                "openvpn": {"clients": [], "servers": {}},
                "wireguard": {"clients": {}, "servers": {}},
            }
        )
        is False
    )
    assert (
        switch_mod._vpn_switch_rows_are_complete(
            {
                "openvpn": {"clients": {}, "servers": {}},
                "wireguard": {"clients": {}, "servers": 0},
            }
        )
        is False
    )


@pytest.mark.parametrize(
    ("unknown_group", "known_group", "unknown_inventory"),
    [
        ("firewall_nat_npt", "firewall_rule", None),
        ("firewall_rule", "firewall_nat_npt", None),
        ("firewall_nat_npt", "firewall_rule", []),
    ],
)
@pytest.mark.asyncio
async def test_repair_preserves_switches_for_an_unknown_firewall_group(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    unknown_group: str,
    known_group: str,
    unknown_inventory: object,
) -> None:
    """Complete repair and preserve registry entries only where inventory supports it.

    Args:
        ph_hass (HomeAssistant): Home Assistant instance with a real entity registry.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        unknown_group (str): Registry ID segment for the group without an inventory.
        known_group (str): Registry ID segment for the group with an inventory.
        unknown_inventory (object): Non-mapping payload for the unknown group.
    """
    known_inventory = {"keep": {"uuid": "keep", "%interface": "wan"}}
    filter_rules_unknown = unknown_group == "firewall_rule"
    state = {
        "firewall": {
            "rules": unknown_inventory if filter_rules_unknown else known_inventory,
            "nat": {
                "source_nat": {},
                "d_nat": {},
                "one_to_one": {},
                "npt": known_inventory if filter_rules_unknown else unknown_inventory,
            },
        }
    }
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=make_coord(state),
        sync_firewall_and_nat=True,
    )
    config_entry.add_to_hass(ph_hass)
    registry = er.async_get(ph_hass)
    # Rule switches are disabled by default, so repair must handle disabled entries.
    unknown_entity, known_entity, stale_entity = (
        registry.async_get_or_create(
            "switch",
            DOMAIN,
            unique_id,
            config_entry=config_entry,
            disabled_by=er.RegistryEntryDisabler.INTEGRATION,
        )
        for unique_id in (
            f"old_{unknown_group}_keep",
            f"old_{known_group}_keep",
            f"old_{known_group}_stale",
        )
    )
    reconciliation = RepairReconciliation(ph_hass, config_entry, RepairMarker(1, "old", "id"))
    config_entry.runtime_data.repair_reconciliation = reconciliation
    reconciliation.prepare()

    add_entities = MagicMock()
    await switch_mod.async_setup_entry(ph_hass, config_entry, add_entities)
    reconciliation.require_platforms_complete(("switch",))
    reconciliation.finalize()

    assert registry.async_get_entity_id("switch", DOMAIN, f"id_{unknown_group}_keep") == (
        unknown_entity.entity_id
    )
    assert registry.async_get(known_entity.entity_id) is not None
    assert registry.async_get(stale_entity.entity_id) is None
    assert [entity.unique_id for entity in add_entities.call_args.args[0]] == [
        f"id_{known_group}_keep"
    ]


@pytest.mark.parametrize(
    ("services", "npt_rules", "keeps_service", "keeps_npt_rule"),
    [
        (None, {}, True, False),
        ([], {}, False, False),
        (None, None, True, True),
    ],
)
@pytest.mark.asyncio
async def test_repair_preserves_switches_only_for_unknown_service_and_rule_inventories(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    services: list[Any] | None,
    npt_rules: dict[str, Any] | None,
    keeps_service: bool,
    keeps_npt_rule: bool,
) -> None:
    """Complete repair and keep service and rule switches only for unknown inventories.

    Args:
        ph_hass (HomeAssistant): Home Assistant instance with a real entity registry.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        services (list[Any] | None): Service inventory reported for the replacement hardware.
        npt_rules (dict[str, Any] | None): NPTv6 rule inventory reported for the replacement hardware.
        keeps_service (bool): Whether repair should keep the existing service switch.
        keeps_npt_rule (bool): Whether repair should keep the existing NPTv6 rule switch.
    """
    state: dict[str, Any] = {
        "firewall": {
            "rules": {},
            "nat": {"source_nat": {}, "d_nat": {}, "one_to_one": {}, "npt": npt_rules},
        },
        "services": services,
    }
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=make_coord(state),
        sync_firewall_and_nat=True,
        sync_services=True,
    )
    config_entry.add_to_hass(ph_hass)
    registry = er.async_get(ph_hass)
    service_entity, npt_entity, stale_rule = (
        registry.async_get_or_create("switch", DOMAIN, unique_id, config_entry=config_entry)
        for unique_id in (
            "old_service_dpinger_status",
            "old_firewall_nat_npt_keep",
            "old_firewall_rule_stale",
        )
    )
    reconciliation = RepairReconciliation(ph_hass, config_entry, RepairMarker(1, "old", "id"))
    config_entry.runtime_data.repair_reconciliation = reconciliation
    reconciliation.prepare()

    add_entities = MagicMock()
    await switch_mod.async_setup_entry(ph_hass, config_entry, add_entities)
    reconciliation.require_platforms_complete(("switch",))
    reconciliation.finalize()

    assert registry.async_get_entity_id("switch", DOMAIN, "id_service_dpinger_status") == (
        service_entity.entity_id if keeps_service else None
    )
    assert registry.async_get_entity_id("switch", DOMAIN, "id_firewall_nat_npt_keep") == (
        npt_entity.entity_id if keeps_npt_rule else None
    )
    assert registry.async_get(stale_rule.entity_id) is None
    add_entities.assert_called_once_with([])


@pytest.mark.parametrize(
    ("state", "sync_option", "expected_key"),
    [
        (
            {"services": [None, {"locked": 1}, {"id": "svc", "locked": 0}]},
            "sync_services",
            "service.svc.status",
        ),
        (
            {
                "openvpn": {
                    "clients": {"bad": {}, "good": {"enabled": False}},
                    "servers": {},
                },
                "wireguard": {"clients": {}, "servers": {}},
            },
            "sync_vpn",
            "openvpn.clients.good",
        ),
        (
            {
                ATTR_UNBOUND_BLOCKLIST: {
                    "legacy": {},
                    "bad": None,
                    "good": {"description": "Good"},
                }
            },
            "sync_unbound",
            "unbound_blocklist.switch.good",
        ),
        (
            {
                ATTR_UNBOUND_BLOCKLIST: {
                    "legacy": None,
                    "bad": None,
                    "good": {"description": "Good"},
                }
            },
            "sync_unbound",
            "unbound_blocklist.switch.good",
        ),
        (
            {
                "firewall": {
                    "rules": {
                        "bad": None,
                        "good": {"uuid": "good", "%interface": ""},
                    },
                    "nat": {"source_nat": {}, "d_nat": {}, "one_to_one": {}, "npt": {}},
                }
            },
            "sync_firewall_and_nat",
            "firewall.rule.good",
        ),
        (
            {
                "firewall": {
                    "rules": {},
                    "nat": {
                        "source_nat": {
                            "bad": {"uuid": "bad", "%interface": ""},
                            "good": {"uuid": "good", "%interface": "wan"},
                        },
                        "d_nat": {},
                        "one_to_one": {},
                        "npt": {},
                    },
                }
            },
            "sync_firewall_and_nat",
            "firewall.nat.source_nat.good",
        ),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_marks_malformed_switch_rows_incomplete(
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
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=make_coord(state),
        **{sync_option: True},
    )
    captured = capture_reconciled_desired_entities(monkeypatch)
    created: list[Any] = []

    await switch_mod.async_setup_entry(
        MagicMock(),
        config_entry,
        cast("AddEntitiesCallback", lambda entities, _=False: created.extend(entities)),
    )

    assert captured["entities"] is None
    assert expected_key in {entity.entity_description.key for entity in created}


@pytest.mark.asyncio
async def test_async_setup_entry_accepts_nat_rule_for_any_interface(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """A destination NAT rule for any interface should leave switch discovery complete.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "firewall": {
            "rules": {},
            "nat": {
                "source_nat": {},
                "d_nat": {"rule1": {"uuid": "rule1", "interface": "", "description": "Test"}},
                "one_to_one": {},
                "npt": {},
            },
        }
    }
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry, coordinator=make_coord(state), sync_firewall_and_nat=True
    )
    captured = capture_reconciled_desired_entities(monkeypatch)

    await switch_mod.async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", lambda entities, _=False: None)
    )

    assert captured["entities"] is not None
    assert [entity.entity_description.key for entity in captured["entities"]] == [
        "firewall.nat.d_nat.rule1"
    ]


@pytest.mark.parametrize(
    ("state", "expected_entities"),
    [
        ({}, None),
        ({"carp": {}}, None),
        ({"carp": {"status_summary": []}}, None),
        ({"carp": {"status_summary": {"maintenance_mode": False, "enabled": True}}}, 1),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_records_none_for_invalid_carp_summary(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    state: dict[str, Any],
    expected_entities: int | None,
) -> None:
    """CARP reconciliation should be incomplete without a status_summary mapping.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        expected_entities (int | None): Expected entity count, or no count assertion when omitted.
    """
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=make_coord(state),
        sync_carp=True,
    )
    captured: dict[str, Any] = {}
    created: list[Any] = []

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: tuple[str, ...] | None = None,
    ) -> None:
        """Capture the desired-entity payload sent to reconciliation.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (tuple[str, ...] | None): Prefixes of retained registry entries.
        """
        captured["entities"] = entities

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture switch entities emitted by setup.

        Args:
            ents (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    monkeypatch.setattr(switch_mod, "record_desired_entities", capture)

    await switch_mod.async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities)
    )

    assert "entities" in captured
    if expected_entities is None:
        assert captured["entities"] is None
        assert len(created) == 0
    else:
        assert isinstance(captured["entities"], list)
        assert len(captured["entities"]) == expected_entities
        assert len(created) == 1


async def collect_setup_carp_switches(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    coordinator: Any,
    *,
    config_data: dict[str, Any] | None = None,
    firmware: Any = "26.1.1",
    include_summary: bool = True,
) -> list[OPNsenseCarpMaintenanceSwitch]:
    """Run switch setup and return CARP maintenance switches.

    Returns:
        list[OPNsenseCarpMaintenanceSwitch]: CARP maintenance entities compiled during setup.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        coordinator (Any): Mock coordinator supplying entity data and client behavior.
        config_data (dict[str, Any] | None): Config-entry data used for this scenario.
        firmware (Any): Firmware version exposed by the coordinator payload.
        include_summary (bool): Whether the coordinator payload includes aggregate lease data.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture switch entities emitted by setup.

        Args:
            entities (Iterable[Any]): Switch entities emitted by setup.
            _update_before_add (bool): Whether HA should refresh entities before adding them.
        """
        calls["entities"] = list(entities)

    coordinator.data = {"host_firmware_version": firmware}
    if include_summary:
        coordinator.data["carp"] = {"status_summary": {"maintenance_mode": False, "enabled": True}}
    config_entry = make_carp_config_entry(
        make_config_entry,
        coordinator,
        {
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
            **(config_data or {}),
        },
    )

    await switch_mod.async_setup_entry(
        ph_hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )
    return [
        entity
        for entity in calls.get("entities", [])
        if isinstance(entity, OPNsenseCarpMaintenanceSwitch)
    ]


@pytest.mark.asyncio
async def test_compile_carp_maintenance_switch(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should compile when CARP summary data exists.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": False, "enabled": True}}}
    config_entry = make_carp_config_entry(make_config_entry, coordinator)

    entities = await _compile_carp_maintenance_switch(config_entry, coordinator, state)

    assert len(entities) == 1
    assert isinstance(entities[0], OPNsenseCarpMaintenanceSwitch)
    assert entities[0].entity_description.key == "carp.maintenance_mode"
    assert entities[0].entity_description.entity_registry_enabled_default is False


@pytest.mark.asyncio
async def test_compile_carp_maintenance_switch_skips_missing_summary(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should not compile without CARP summary data.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_carp_config_entry(make_config_entry, coordinator)

    entities = await _compile_carp_maintenance_switch(config_entry, coordinator, {"carp": {}})

    assert entities == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("config_data", "expected_count"),
    [
        pytest.param(
            {},
            1,
            id="default-carp-sync-enabled",
        ),
        pytest.param(
            {CONF_SYNC_CARP: True},
            1,
            id="carp-sync-enabled",
        ),
        pytest.param(
            {CONF_SYNC_CARP: False},
            0,
            id="carp-sync-disabled",
        ),
    ],
)
async def test_async_setup_entry_carp_maintenance_switch_sync_gate(
    coordinator: MagicMock,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    config_data: dict[str, Any],
    expected_count: int,
) -> None:
    """CARP maintenance switch should follow the CARP sync flag.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        config_data (dict[str, Any]): Config-entry data used for this scenario.
        expected_count (int): Expected number of compiled entities.
    """
    carp_switches = await collect_setup_carp_switches(
        ph_hass,
        make_config_entry,
        coordinator,
        config_data=config_data,
    )
    assert len(carp_switches) == expected_count


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("firmware", "include_summary", "expected_count"),
    [
        pytest.param("26.1", True, 1, id="old-firmware-with-carp-summary"),
        pytest.param(object(), True, 1, id="invalid-firmware-with-carp-summary"),
        pytest.param("26.1.1", False, 0, id="supported-firmware-without-carp-summary"),
    ],
)
async def test_async_setup_entry_carp_maintenance_switch_uses_summary_shape(
    coordinator: MagicMock,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    firmware: Any,
    include_summary: bool,
    expected_count: int,
) -> None:
    """CARP maintenance switch should compile from CARP summary shape.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        firmware (Any): Firmware version exposed by the coordinator payload.
        include_summary (bool): Whether the coordinator payload includes aggregate lease data.
        expected_count (int): Expected number of compiled entities.
    """
    carp_switches = await collect_setup_carp_switches(
        ph_hass,
        make_config_entry,
        coordinator,
        firmware=firmware,
        include_summary=include_summary,
    )
    assert len(carp_switches) == expected_count


@pytest.mark.asyncio
async def test_carp_maintenance_switch_state_and_toggle(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should mirror summary state and toggle maintenance mode.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": False, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = MagicMock()
    entity._client.toggle_carp_maintenance_mode = AsyncMock(return_value=True)

    entity._handle_coordinator_update()
    assert entity.available is True
    assert entity.is_on is False

    await entity.async_turn_on()

    entity._client.toggle_carp_maintenance_mode.assert_awaited_once()
    assert entity.is_on is True
    assert entity.delay_update is True

    entity.delay_update = False
    state["carp"]["status_summary"]["maintenance_mode"] = True
    entity._client.toggle_carp_maintenance_mode = AsyncMock(return_value=True)

    await entity.async_turn_off()

    entity._client.toggle_carp_maintenance_mode.assert_awaited_once()
    assert entity.is_on is False
    assert entity.delay_update is True


@pytest.mark.asyncio
async def test_carp_maintenance_switch_ignores_updates_during_delay(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should keep optimistic state during update delay.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": True, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._handle_coordinator_update()
    assert entity.is_on is True

    entity.delay_update = True
    state["carp"]["status_summary"]["maintenance_mode"] = False
    entity._handle_coordinator_update()

    assert entity.is_on is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "initial_state", "refreshed_state"),
    [
        pytest.param("async_turn_on", False, True, id="turn-on-already-on-after-refresh"),
        pytest.param("async_turn_off", True, False, id="turn-off-already-off-after-refresh"),
    ],
)
async def test_carp_maintenance_switch_refreshes_before_toggle(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    method_name: str,
    initial_state: bool,
    refreshed_state: bool,
) -> None:
    """CARP maintenance should not toggle when refreshed state already matches.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        method_name (str): Client method configured for the tested failure path.
        initial_state (bool): Switch state before the tested action.
        refreshed_state (bool): Switch state returned by the refresh after the action.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": initial_state, "enabled": True}}}
    coordinator = make_coord(state)

    async def refresh_state() -> None:
        """Set refreshed CARP maintenance state."""
        state["carp"]["status_summary"]["maintenance_mode"] = refreshed_state

    coordinator.async_request_refresh = AsyncMock(side_effect=refresh_state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = MagicMock()
    entity._client.toggle_carp_maintenance_mode = AsyncMock(return_value=True)
    entity._handle_coordinator_update()

    await getattr(entity, method_name)()

    coordinator.async_request_refresh.assert_awaited_once()
    entity._client.toggle_carp_maintenance_mode.assert_not_awaited()
    assert entity.is_on is refreshed_state
    assert entity.delay_update is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("first_method_name", "second_method_name", "initial_state", "optimistic_state"),
    [
        pytest.param("async_turn_on", "async_turn_on", False, True, id="turn-on-then-turn-on"),
        pytest.param("async_turn_on", "async_turn_off", False, True, id="turn-on-then-turn-off"),
        pytest.param("async_turn_off", "async_turn_off", True, False, id="turn-off-then-turn-off"),
        pytest.param("async_turn_off", "async_turn_on", True, False, id="turn-off-then-turn-on"),
    ],
)
async def test_carp_maintenance_switch_ignores_service_calls_during_delay(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    first_method_name: str,
    second_method_name: str,
    initial_state: bool,
    optimistic_state: bool,
) -> None:
    """CARP maintenance should not toggle again while optimistic state is pending.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        first_method_name (str): First client method invoked by the tested action.
        second_method_name (str): Second client method invoked by the tested action.
        initial_state (bool): Switch state before the tested action.
        optimistic_state (bool): Optimistic switch state expected before coordinator refresh.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": initial_state, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = MagicMock()
    entity._client.toggle_carp_maintenance_mode = AsyncMock(return_value=True)
    entity._handle_coordinator_update()

    await getattr(entity, first_method_name)()
    assert entity.is_on is optimistic_state
    assert entity.delay_update is True

    coordinator.async_request_refresh.reset_mock()
    await getattr(entity, second_method_name)()

    coordinator.async_request_refresh.assert_not_awaited()
    entity._client.toggle_carp_maintenance_mode.assert_awaited_once()
    assert entity.is_on is optimistic_state
    assert entity.delay_update is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "initial_state"), [("async_turn_on", False), ("async_turn_off", True)]
)
async def test_carp_maintenance_switch_serializes_overlapping_requests(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    method_name: str,
    initial_state: bool,
) -> None:
    """CARP maintenance toggles should only execute one backend call at a time.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        method_name (str): Client method configured for the tested failure path.
        initial_state (bool): Switch state before the tested action.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": initial_state, "enabled": True}}}
    coordinator = make_coord(state)
    refresh_gate = asyncio.Event()
    refresh_started = asyncio.Event()
    toggle_gate = asyncio.Event()
    toggle_started = asyncio.Event()
    refresh_calls = 0

    async def refresh_side_effect() -> None:
        """Pause refresh so both toggle paths overlap."""
        nonlocal refresh_calls
        refresh_calls += 1
        refresh_started.set()
        if refresh_calls <= 2:
            await refresh_gate.wait()

    toggle_calls = 0

    async def toggle_side_effect() -> bool:
        """Pause toggles so both requests can overlap before completion.

        Returns:
            bool: Successful toggle result released after synchronization.
        """
        nonlocal toggle_calls
        toggle_calls += 1
        toggle_started.set()
        if toggle_calls <= 2:
            await toggle_gate.wait()
        return True

    coordinator.async_request_refresh = AsyncMock(side_effect=refresh_side_effect)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = MagicMock()
    entity._client.toggle_carp_maintenance_mode = AsyncMock(side_effect=toggle_side_effect)

    first_task = asyncio.create_task(getattr(entity, method_name)())
    second_task = asyncio.create_task(getattr(entity, method_name)())

    await refresh_started.wait()
    refresh_gate.set()
    await toggle_started.wait()
    toggle_gate.set()
    await first_task
    await second_task

    coordinator.async_request_refresh.assert_awaited_once()
    entity._client.toggle_carp_maintenance_mode.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "maintenance_mode"),
    [
        pytest.param("async_turn_on", False, id="turn-on-no-client"),
        pytest.param("async_turn_off", True, id="turn-off-no-client"),
    ],
)
async def test_carp_maintenance_switch_turn_returns_without_client(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    method_name: str,
    maintenance_mode: bool,
) -> None:
    """CARP maintenance switch should not refresh or toggle without a client.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        method_name (str): Client method configured for the tested failure path.
        maintenance_mode (bool): Maintenance mode reported by the coordinator or action result.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": maintenance_mode, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._handle_coordinator_update()

    await getattr(entity, method_name)()

    coordinator.async_request_refresh.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "maintenance_mode"),
    [
        pytest.param("async_turn_on", False, id="turn-on-missing-method"),
        pytest.param("async_turn_off", True, id="turn-off-missing-method"),
    ],
)
async def test_carp_maintenance_switch_turn_returns_without_toggle_method(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    method_name: str,
    maintenance_mode: bool,
) -> None:
    """CARP maintenance switch should not refresh or toggle without toggle support.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        method_name (str): Client method configured for the tested failure path.
        maintenance_mode (bool): Maintenance mode reported by the coordinator or action result.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": maintenance_mode, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = cast("Any", object())
    entity._handle_coordinator_update()

    await getattr(entity, method_name)()

    coordinator.async_request_refresh.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "maintenance_mode", "expected_state"),
    [
        pytest.param("async_turn_on", False, False, id="turn-on-fails"),
        pytest.param("async_turn_off", True, True, id="turn-off-fails"),
    ],
)
async def test_carp_maintenance_switch_failed_toggle_keeps_state(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    method_name: str,
    maintenance_mode: bool,
    expected_state: bool,
) -> None:
    """CARP maintenance switch should keep current state when toggle fails.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        method_name (str): Client method configured for the tested failure path.
        maintenance_mode (bool): Maintenance mode reported by the coordinator or action result.
        expected_state (bool): Expected switch state after the operation.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": maintenance_mode, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)
    entity._client = MagicMock()
    entity._client.toggle_carp_maintenance_mode = AsyncMock(return_value=False)
    entity._handle_coordinator_update()

    await getattr(entity, method_name)()

    entity._client.toggle_carp_maintenance_mode.assert_awaited_once()
    assert entity.is_on is expected_state
    assert entity.delay_update is False


@pytest.mark.asyncio
async def test_carp_maintenance_switch_unavailable_without_summary(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should become unavailable without summary data.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = make_coord({"carp": {}})
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)

    entity._handle_coordinator_update()

    assert entity.available is False


@pytest.mark.asyncio
async def test_carp_maintenance_switch_unavailable_clears_attrs(
    coordinator: MagicMock,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP entity should clear stale attrs when state becomes unavailable.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "carp": {
            "status_summary": {
                "maintenance_mode": False,
                "state": "MASTER",
                "enabled": True,
                "demotion": 1,
                "status_message": "ok",
                "vip_count": 2,
            }
        }
    }
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)

    entity._handle_coordinator_update()
    assert entity.available is True
    assert entity.extra_state_attributes == {
        "state": "MASTER",
        "enabled": True,
        "demotion": 1,
        "status_message": "ok",
        "vip_count": 2,
        "master_count": None,
        "backup_count": None,
        "other_count": None,
        "interfaces": None,
    }

    state["carp"] = {}
    entity._handle_coordinator_update()

    assert entity.available is False
    assert entity.extra_state_attributes == {}


@pytest.mark.asyncio
async def test_carp_maintenance_switch_unavailable_without_mapping_state(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should become unavailable without mapping state.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = make_coord([])
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)

    entity._handle_coordinator_update()

    assert entity.available is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("maintenance_state", "maintenance_mode"),
    [
        pytest.param("unknown", False, id="unknown-state"),
        pytest.param("unavailable", False, id="unavailable-state"),
        pytest.param("ok", None, id="missing-maintenance-mode"),
        pytest.param("ok", "maybe", id="untrusted-maintenance-mode"),
        pytest.param("ok", object(), id="unsupported-maintenance-mode"),
    ],
)
async def test_carp_maintenance_switch_unavailable_for_untrusted_summary(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
    maintenance_state: str,
    maintenance_mode: Any,
) -> None:
    """CARP maintenance switch should be unavailable when summary state is unreliable.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        maintenance_state (str): CARP maintenance state supplied by the coordinator.
        maintenance_mode (Any): Maintenance mode reported by the coordinator or action result.
    """
    coordinator = make_coord(
        {
            "carp": {
                "status_summary": {
                    "maintenance_mode": maintenance_mode,
                    "state": maintenance_state,
                    "enabled": True,
                }
            }
        }
    )
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)

    entity._handle_coordinator_update()

    assert entity.available is False
    assert entity.is_on is False


@pytest.mark.asyncio
async def test_carp_maintenance_switch_icon(
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP maintenance switch should use an alert icon while maintenance is on.

    Args:
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {"carp": {"status_summary": {"maintenance_mode": True, "enabled": True}}}
    coordinator = make_coord(state)
    entity = make_carp_maintenance_switch(ph_hass, make_config_entry, coordinator)

    entity._handle_coordinator_update()
    assert entity.icon == "mdi:server-network-off"

    state["carp"]["status_summary"]["maintenance_mode"] = False
    entity._handle_coordinator_update()
    assert entity.icon is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("compile_fn", "state", "client_methods"),
    [
        (
            _compile_service_switches,
            {
                "services": [
                    {
                        "id": "svc1",
                        "name": "svc",
                        "description": "MySvc",
                        "locked": 0,
                        "status": True,
                    }
                ]
            },
            ("start_service", "stop_service"),
        ),
        (
            _compile_unbound_switches,
            {"unbound_blocklist": {"legacy": {"enabled": "1"}}},
            ("enable_unbound_blocklist", "disable_unbound_blocklist"),
        ),
        (
            _compile_firewall_rules_switches,
            {
                "firewall": {
                    "rules": {
                        "rule1": {
                            "uuid": "rule1",
                            "description": "Test Firewall Rule",
                            "%interface": "wan",
                            "enabled": "1",
                        }
                    }
                }
            },
            ("toggle_firewall_rule", "toggle_firewall_rule"),
        ),
        (
            _compile_nat_source_rules_switches,
            {
                "firewall": {
                    "nat": {
                        "source_nat": {
                            "nat1": {
                                "uuid": "nat1",
                                "description": "Source NAT Rule",
                                "%interface": "wan",
                                "enabled": "1",
                            }
                        }
                    }
                }
            },
            ("toggle_nat_rule", "toggle_nat_rule"),
        ),
        (
            _compile_nat_destination_rules_switches,
            {
                "firewall": {
                    "nat": {
                        "d_nat": {
                            "dnat1": {
                                "uuid": "dnat1",
                                "description": "Destination NAT Rule",
                                "%interface": "wan",
                                "enabled": "1",
                            }
                        }
                    }
                }
            },
            ("toggle_nat_rule", "toggle_nat_rule"),
        ),
        (
            _compile_nat_one_to_one_rules_switches,
            {
                "firewall": {
                    "nat": {
                        "one_to_one": {
                            "oto1": {
                                "uuid": "oto1",
                                "description": "One-to-One NAT Rule",
                                "%interface": "wan",
                                "enabled": "1",
                            }
                        }
                    }
                }
            },
            ("toggle_nat_rule", "toggle_nat_rule"),
        ),
        (
            _compile_nat_npt_rules_switches,
            {
                "firewall": {
                    "nat": {
                        "npt": {
                            "npt1": {
                                "uuid": "npt1",
                                "description": "NPT NAT Rule",
                                "%interface": "wan",
                                "enabled": "1",
                            }
                        }
                    }
                }
            },
            ("toggle_nat_rule", "toggle_nat_rule"),
        ),
    ],
)
async def test_switch_toggle_variants(
    coordinator: MagicMock,
    ph_hass: Any,
    compile_fn: Any,
    state: MutableMapping[str, Any],
    client_methods: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Generic param test for switches that support enable/disable-style clients.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        compile_fn (Any): Entity compiler exercised by the parameterized case.
        state (MutableMapping[str, Any]): Coordinator payload used for this test scenario.
        client_methods (Any): Mock client methods configured for the scenario.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"},
        title="OPNsenseTest",
    )
    # runtime_data is provided by the factory as a MagicMock; attach coordinator
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    coordinator.data = state

    ents = await compile_fn(config_entry, coordinator, state)
    assert len(ents) >= 1
    ent = ents[0]

    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    # prefer unique id if present, otherwise fall back to entity_description.key
    unique = getattr(ent, "_attr_unique_id", None)
    ent.entity_id = f"switch.{unique or ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    # attach client with AsyncMock methods named per the compile target
    on_mock = AsyncMock(return_value=True)
    off_mock = AsyncMock(return_value=True)
    client_kwargs = {client_methods[0]: on_mock, client_methods[1]: off_mock}
    ent._client = MagicMock()
    for k, v in client_kwargs.items():
        setattr(ent._client, k, v)

    ent._handle_coordinator_update()
    assert ent.available is True

    # call turn_on/turn_off and assert client methods called
    await ent.async_turn_on()
    # turning on should set delay_update for entities that perform delayed updates
    assert ent.delay_update is True

    await ent.async_turn_off()
    # turning off should also set delay_update
    assert ent.delay_update is True

    # Check that the correct client methods were called
    if client_methods[0] == client_methods[1]:
        # Same method for on/off with different parameters
        if "firewall_rule" in client_methods[0]:
            # toggle_firewall_rule(rule_id, action)
            getattr(ent._client, client_methods[0]).assert_has_awaits(
                [
                    ((ent._rule_id, "on"), {}),
                    ((ent._rule_id, "off"), {}),
                ],
                any_order=True,
            )
        else:
            # toggle_nat_rule(rule_type, rule_id, action)
            getattr(ent._client, client_methods[0]).assert_has_awaits(
                [
                    ((ent._nat_rule_type, ent._rule_id, "on"), {}),
                    ((ent._nat_rule_type, ent._rule_id, "off"), {}),
                ],
                any_order=True,
            )
    else:
        # Different methods for on/off
        getattr(ent._client, client_methods[0]).assert_awaited_once()
        getattr(ent._client, client_methods[1]).assert_awaited_once()


@pytest.mark.asyncio
async def test_async_setup_entry_all_flags(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Async setup should create entities for all enabled sync flags.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture the entities created during setup for later assertions.

        Args:
            entities (Iterable[Any]): Sequence of switch entities added by ``async_setup_entry``.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["len"] = len(list(entities))

    # create a state that contains one of each entity type
    state = {
        "firewall": {
            "rules": {
                "r1": {
                    "uuid": "r1",
                    "description": "Test",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Source NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                }
            },
        },
        "services": [{"id": "s1", "name": "svc", "locked": 0, "status": True}],
        "openvpn": {"clients": {"c1": {"enabled": True, "name": "C1"}}, "servers": {}},
        "wireguard": {"clients": {}, "servers": {}},
        "unbound_blocklist": {"legacy": {"enabled": "1"}},
        "host_firmware_version": "26.1.1",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: True,
            CONF_SYNC_VPN: True,
            CONF_SYNC_UNBOUND: True,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    hass = ph_hass
    await switch_mod.async_setup_entry(
        hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    # compute expected counts from coordinator.data to avoid brittle hard-coded value
    expected = 0
    firewall_cfg = coordinator.data.get("firewall", {})
    expected += len(firewall_cfg.get("rules", {}))
    for nat_rules in firewall_cfg.get("nat", {}).values():
        expected += len(nat_rules)
    # services
    expected += len(coordinator.data.get("services", []) or [])
    # vpn clients+servers for enabled VPN platforms
    for vpn_key in ("openvpn", "wireguard"):
        vpn_blob = coordinator.data.get(vpn_key, {})
        # clients and servers are dicts keyed by uuid
        expected += len(vpn_blob.get("clients", {}) or {})
        expected += len(vpn_blob.get("servers", {}) or {})
    # unbound blocklist counts as a single entity when enabled
    expected += 1

    assert calls.get("len") == expected


@pytest.mark.asyncio
async def test_async_setup_entry_new_firewall_api(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Async setup should create native firewall entities from available payload data.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture the entities created during setup for later assertions.

        Args:
            entities (Iterable[Any]): Sequence of switch entities added by ``async_setup_entry``.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["len"] = len(list(entities))

    # create a state that contains new firewall API structure
    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Test Firewall Rule",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Test Source NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
                "d_nat": {
                    "dnat1": {
                        "uuid": "dnat1",
                        "description": "Test Destination NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
                "one_to_one": {
                    "oto1": {
                        "uuid": "oto1",
                        "description": "Test One-to-One NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
                "npt": {
                    "npt1": {
                        "uuid": "npt1",
                        "description": "Test NPT NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
            },
        },
        "host_firmware_version": "26.1.1",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    hass = ph_hass
    await switch_mod.async_setup_entry(
        hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    # Should create entities for each rule type in new API
    expected = 5  # 1 firewall rule + 4 NAT rules
    assert calls.get("len") == expected


@pytest.mark.asyncio
async def test_async_setup_entry_new_firewall_api_without_firmware_uses_firewall_state(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Available firewall state should drive setup when firmware is missing.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities created during setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["len"] = len(list(entities))

    # create state without host_firmware_version; payload availability gates the feature
    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Config-Fallback Firewall Rule",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Config-Fallback Source NAT",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
            },
        }
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    await switch_mod.async_setup_entry(
        ph_hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    assert calls.get("len") == 2


@pytest.mark.asyncio
async def test_async_setup_entry_uses_firewall_state_for_old_firmware(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Available firewall state should drive setup regardless of firmware metadata.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Old firmware legacy path",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Old firmware source nat",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
                "d_nat": {
                    "dnat1": {
                        "uuid": "dnat1",
                        "description": "Old firmware destination nat",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
                "one_to_one": {},
                "npt": {},
            },
        },
        "host_firmware_version": "25.1",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    await switch_mod.async_setup_entry(
        ph_hass,
        config_entry,
        cast("AddEntitiesCallback", fake_add_entities),
    )

    assert len(calls.get("entities", [])) == 3


@pytest.mark.asyncio
async def test_async_setup_entry_uses_firewall_state_when_firmware_unknown(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Available firewall state should drive setup when firmware is unknown.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Decisive firmware",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Decisive source nat",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                },
            },
        },
        "host_firmware_version": object(),
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    await switch_mod.async_setup_entry(
        ph_hass,
        config_entry,
        cast("AddEntitiesCallback", fake_add_entities),
    )

    assert len(calls.get("entities", [])) == 2


@pytest.mark.asyncio
async def test_async_setup_entry_compiles_available_native_sections_independently(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """A malformed NAT section should not suppress valid firewall rule entities.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Malformed Firewall Rule",
                    "%interface": "wan",
                    "enabled": "1",
                }
            },
            "nat": "legacy",
        },
        "host_firmware_version": "26.1.1",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: True,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: False,
        },
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    await switch_mod.async_setup_entry(
        ph_hass,
        config_entry,
        cast("AddEntitiesCallback", fake_add_entities),
    )

    entities = calls.get("entities", [])
    assert len(entities) == 1
    assert isinstance(entities[0], OPNsenseFirewallRuleSwitch)


def test_vpn_icon_property(make_config_entry: Callable[..., MockConfigEntry]) -> None:
    """VPN switch exposes the expected icon when available and on.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="openvpn.clients.c1", name="VPNC")
    coord = make_coord({})
    config_entry = make_config_entry(data={CONF_DEVICE_UNIQUE_ID: "dev1"}, title="OPNsenseTest")
    setattr(config_entry.runtime_data, COORDINATOR, coord)
    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coord,
        entity_description=desc,
    )
    ent._attr_is_on = True
    ent._available = True
    assert ent.icon == "mdi:folder-key-network"


@pytest.mark.asyncio
async def test_unbound_and_vpn_variations(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Compile and exercise unbound and VPN switch variations.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"},
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    dnsbl = {
        "enabled": "1",
        "safesearch": "1",
        "type": "a",
        "lists": "u",
        "whitelists": "w",
        "blocklists": "b",
        "wildcards": "x",
        "address": "1.2.3.4",
        "nxdomain": "1",
    }
    state = {
        "unbound_blocklist": {"legacy": dnsbl},
        "host_firmware_version": "25.7.7",
        "openvpn": {
            "clients": {"u1": {"enabled": True, "name": "C1"}},
            "servers": {"s1": {"enabled": False, "name": "S1"}},
        },
        "wireguard": {"clients": {}, "servers": {}},
    }
    coordinator.data = state

    # Prefer exercising the public setup path to reduce coupling to private
    # compile helpers: run async_setup_entry and inspect created entities.
    created: list = []

    async def run_setup() -> None:
        """Run the public setup flow and collect the created switch entities."""

        def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
            """Collect the switch entities created by ``async_setup_entry``.

            Args:
                ents (Iterable[Any]): Sequence of switch entities emitted by setup.
                _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
            """
            created.extend(ents)

        await switch_mod.async_setup_entry(
            MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities)
        )

    await run_setup()

    # find the unbound and vpn entities we expect
    unbound = next(
        e
        for e in created
        if getattr(e, "entity_description", None)
        and e.entity_description.key.startswith("unbound_blocklist")
    )
    vpn_ents = [e for e in created if isinstance(e, OPNsenseVPNSwitch)]

    # use PHCC-provided hass fixture
    hass = ph_hass
    unbound.hass = hass
    unbound.coordinator = make_coord(state)
    unbound.entity_id = f"switch.{unbound._attr_unique_id}"
    stub_async_write_ha_state(unbound)
    unbound._client = MagicMock()
    unbound._client.enable_unbound_blocklist = AsyncMock(return_value=True)
    unbound._client.disable_unbound_blocklist = AsyncMock(return_value=True)
    unbound._handle_coordinator_update()
    assert unbound.available is True
    assert unbound.is_on is True

    await unbound.async_turn_off()
    assert unbound.is_on is False
    unbound._client.disable_unbound_blocklist.assert_awaited_once()

    assert any(isinstance(e, OPNsenseVPNSwitch) for e in vpn_ents)
    for vpn in vpn_ents:
        vpn.hass = hass
        vpn.coordinator = make_coord(state)
        vpn.entity_id = f"switch.{vpn.entity_description.key}"
        stub_async_write_ha_state(vpn)
        vpn._client = MagicMock()
        vpn._client.toggle_vpn_instance = AsyncMock(return_value=True)
        vpn._handle_coordinator_update()
        assert vpn.available is True
        inst = state.get(vpn._vpn_type, {}).get(vpn._clients_servers, {}).get(vpn._uuid)
        assert isinstance(inst, MutableMapping)
        assert vpn.is_on is bool(inst.get("enabled"))


def test_delay_update_setter(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Delay update setter captures and removes scheduled removers correctly.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="service.s1.status", name="DelayTest")
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"},
        title="OPNsenseTest",
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseServiceSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    # synchronous test: use a plain hass-like object with a dedicated loop
    hass_local = MagicMock(spec=HomeAssistant)
    loop = asyncio.new_event_loop()
    try:
        hass_local.loop = loop
        hass_local.data = {}
        ent.hass = hass_local
        called = {"removed": False}

        def fake_async_call_later(*args: Any, **kwargs: Any) -> Callable[[], None]:
            """Return a removable callback stub instead of scheduling real work.

            Args:
                args (Any): Additional positional arguments accepted by the test double.
                kwargs (Any): Additional keyword arguments accepted by the test double.

            Returns:
                Callable[[], None]: Remover callback for the fake scheduled action.
            """

            def remover() -> None:
                """Record that the delayed callback remover was invoked."""
                called["removed"] = True

            return remover

        monkeypatch.setattr(
            "custom_components.opnsense.switch.async_call_later", fake_async_call_later
        )

        ent.delay_update = True
        assert ent.delay_update is True
        ent.delay_update = False
        assert called["removed"] is True
    finally:
        # make sure we close the loop created for this test
        with contextlib.suppress(RuntimeError):
            loop.close()


@pytest.mark.asyncio
async def test_vpn_turn_on_off_calls_client_and_sets_delay(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VPN switch should call toggle_vpn_instance, update state, and enable delay_update.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    # replace async_call_later so tests don't schedule real callbacks
    def fake_async_call_later(
        hass: HomeAssistant, delay: float, action: Callable[..., None]
    ) -> Callable[[], None]:
        """Return a no-op remover instead of scheduling a delayed callback.

        Returns:
            Callable[[], None]: No-op remover for the unscheduled callback.

        Args:
            hass (HomeAssistant): Home Assistant instance that would own the scheduled callback.
            delay (float): Delay value that would normally be used for scheduling.
            action (Callable[..., None]): Callback that would normally run after the delay expires.
        """

        def remover() -> None:
            """Discard the delayed callback without executing any work."""
            return

        return remover

    monkeypatch.setattr("custom_components.opnsense.switch.async_call_later", fake_async_call_later)

    desc = SwitchEntityDescription(key="openvpn.clients.c1", name="VPNC")
    coord = make_coord({"openvpn": {"clients": {"c1": {"enabled": False, "name": "C1"}}}})
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coord)

    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coord,
        entity_description=desc,
    )
    # attach hass and coordinator similar to other tests
    ent.hass = ph_hass
    ent.coordinator = make_coord(coord.data)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    # client toggles VPN instance
    ent._client = MagicMock()
    ent._client.toggle_vpn_instance = AsyncMock(return_value=True)

    # ensure start state is off
    ent._attr_is_on = False

    # turn on -> should call client and set is_on and delay_update
    await ent.async_turn_on()
    ent._client.toggle_vpn_instance.assert_awaited_once_with(
        "openvpn", "clients", "c1", toggle_on_off="on"
    )
    assert ent.is_on is True
    assert ent.delay_update is True

    # turn off -> should send the explicit off target
    ent._client.toggle_vpn_instance.reset_mock()
    await ent.async_turn_off()
    ent._client.toggle_vpn_instance.assert_awaited_once_with(
        "openvpn", "clients", "c1", toggle_on_off="off"
    )
    assert ent.is_on is False
    assert ent.delay_update is True


@pytest.mark.asyncio
async def test_compile_unbound_extended_and_toggle(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Compile extended unbound blocklist switches and exercise toggle behavior.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # create state with two extended blocklists
    state = {
        "unbound_blocklist": {
            "u1": {"enabled": "1", "description": "One"},
            "u2": {"enabled": "0", "description": "Two"},
        },
        "host_firmware_version": "25.7.8",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"}, title="OPNsenseTest"
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ents = await _compile_unbound_switches(config_entry, coordinator, state)
    # expect two switches (one per uuid)
    assert len(ents) == 2

    # pick one entity and exercise client toggle methods; ensure uuid passed
    ent = next(e for e in ents if e.entity_description.key.endswith(".u1"))
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id or ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    # attach client with AsyncMock methods
    ent._client = MagicMock()
    ent._client.enable_unbound_blocklist = AsyncMock(return_value=True)
    ent._client.disable_unbound_blocklist = AsyncMock(return_value=True)

    # initial update should mark available and on
    ent._handle_coordinator_update()
    assert ent.available is True
    assert ent.is_on is True

    # toggling off should call disable with uuid
    await ent.async_turn_off()
    ent._client.disable_unbound_blocklist.assert_awaited_once_with("u1")

    # toggling on should call enable with uuid
    await ent.async_turn_on()
    ent._client.enable_unbound_blocklist.assert_awaited_once_with("u1")

    # nothing more to assert for VPN here; unbound toggle assertions complete


@pytest.mark.asyncio
async def test_compile_unbound_switches_skips_empty_rows(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Empty legacy and extended Unbound rows should be skipped during compile.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "unbound_blocklist": {
            "legacy": {},
            "u1": {},
            "u2": {"enabled": "1", "description": "Two"},
        },
    }
    coordinator.data = state
    config_entry = make_config_entry(data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ents = await _compile_unbound_switches(config_entry, coordinator, state)

    assert len(ents) == 1
    assert {ent.entity_description.key for ent in ents} == {"unbound_blocklist.switch.u2"}


@pytest.mark.asyncio
async def test_compile_unbound_switches_handles_legacy_and_extended_payloads(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Compile legacy and extended unbound switches from payload shape.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "unbound_blocklist": {
            "legacy": {"enabled": "1"},
            "u1": {"enabled": "1", "description": "One"},
        },
    }
    coordinator.data = state
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ents = await _compile_unbound_switches(config_entry, coordinator, state)

    assert len(ents) == 2
    assert any(isinstance(ent, OPNsenseUnboundBlocklistSwitchLegacy) for ent in ents)
    assert any(isinstance(ent, OPNsenseUnboundBlocklistSwitch) for ent in ents)


@pytest.mark.asyncio
async def test_async_setup_entry_marks_empty_unbound_rows_incomplete(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Empty Unbound rows should not be authoritative while valid siblings still compile.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    state = {
        "unbound_blocklist": {
            "legacy": {},
            "u1": {},
            "good": {"enabled": "1", "description": "Good Row"},
        },
    }
    coordinator = make_coord(state)
    config_entry = setup_switch_reconciliation_entry(
        make_config_entry,
        coordinator=coordinator,
        sync_unbound=True,
    )
    captured = capture_reconciled_desired_entities(monkeypatch)
    created: list[Any] = []

    await switch_mod.async_setup_entry(
        MagicMock(),
        config_entry,
        cast("AddEntitiesCallback", lambda entities, _=False: created.extend(entities)),
    )

    assert captured["entities"] is None
    assert {entity.entity_description.key for entity in created} == {
        "unbound_blocklist.switch.good"
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("service", "target", "cached_is_on", "client_result", "expected_is_on", "expected_delay"),
    [
        pytest.param("async_turn_on", "on", True, True, True, True, id="on-stale-success"),
        pytest.param("async_turn_off", "off", False, True, False, True, id="off-stale-success"),
        pytest.param("async_turn_on", "on", True, False, True, False, id="on-stale-failure"),
        pytest.param("async_turn_off", "off", False, False, False, False, id="off-stale-failure"),
        pytest.param("async_turn_on", "on", False, False, False, False, id="on-failure"),
        pytest.param("async_turn_off", "off", True, False, True, False, id="off-failure"),
        pytest.param("async_turn_on", "on", False, None, False, False, id="on-missing-client"),
        pytest.param("async_turn_off", "off", True, None, True, False, id="off-missing-client"),
    ],
)
async def test_vpn_turn_on_off_sends_target_despite_cached_state(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    ph_hass: Any,
    service: str,
    target: str,
    cached_is_on: bool,
    client_result: bool | None,
    expected_is_on: bool,
    expected_delay: bool,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VPN commands send their explicit target whatever the cached state says.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        service (str): Name of the entity turn-on or turn-off method to call.
        target (str): Explicit state expected to be sent to the client.
        cached_is_on (bool): Cached entity state before the command.
        client_result (bool | None): Client result, or None when no client is available.
        expected_is_on (bool): Expected entity state after the command.
        expected_delay (bool): Whether coordinator updates should be delayed afterward.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # replace async_call_later to avoid scheduling
    monkeypatch.setattr(
        "custom_components.opnsense.switch.async_call_later",
        lambda hass, delay, action: lambda: None,
    )

    desc = SwitchEntityDescription(key="openvpn.clients.c2", name="VPNC2")
    coord = make_coord({"openvpn": {"clients": {"c2": {"enabled": True, "name": "C2"}}}})
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coord)

    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coord,
        entity_description=desc,
    )
    ent.hass = ph_hass
    ent.coordinator = make_coord(coord.data)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    toggle = AsyncMock(return_value=client_result)
    if client_result is None:
        ent._client = None
    else:
        ent._client = MagicMock()
        ent._client.toggle_vpn_instance = toggle

    ent._attr_is_on = cached_is_on
    await getattr(ent, service)()

    if client_result is None:
        toggle.assert_not_awaited()
    else:
        toggle.assert_awaited_once_with("openvpn", "clients", "c2", toggle_on_off=target)
    assert ent.is_on is expected_is_on
    assert ent.delay_update is expected_delay


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("client_result", "expected_is_on", "expected_delay"),
    [
        pytest.param(True, False, True, id="success"),
        pytest.param(False, True, False, id="client-failure"),
        pytest.param(None, True, False, id="missing-client"),
    ],
)
async def test_vpn_async_turn_off_variations(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    ph_hass: Any,
    client_result: Any,
    expected_is_on: Any,
    expected_delay: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parameterize async_turn_off behavior for success, failure, and missing client.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        client_result (Any): Result returned by the mocked client operation.
        expected_is_on (Any): Expected result of the entity is_on property.
        expected_delay (Any): Expected delay passed to the mocked refresh path.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # avoid scheduling real async_call_later during tests
    monkeypatch.setattr(
        "custom_components.opnsense.switch.async_call_later",
        lambda hass, delay, action: lambda: None,
    )

    desc = SwitchEntityDescription(key="openvpn.clients.cx", name="VPNCX")
    coord = make_coord({"openvpn": {"clients": {"cx": {"enabled": True, "name": "CX"}}}})
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coord)

    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coord,
        entity_description=desc,
    )
    ent.hass = ph_hass
    ent.coordinator = make_coord(coord.data)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    # set initial state as on so turn_off proceeds
    ent._attr_is_on = True

    if client_result is None:
        ent._client = None
    else:
        ent._client = MagicMock()
        ent._client.toggle_vpn_instance = AsyncMock(return_value=client_result)

    await ent.async_turn_off()

    assert ent.is_on is expected_is_on
    assert ent.delay_update is expected_delay

    if ent._client is not None:
        ent._client.toggle_vpn_instance.assert_awaited_once_with(
            "openvpn", "clients", "cx", toggle_on_off="off"
        )


@pytest.mark.asyncio
async def test_unbound_missing_sets_unavailable(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Unbound switch becomes unavailable when expected data is missing.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    initial_state = {"unbound_blocklist": {"legacy": {"enabled": "1"}}}
    coordinator.data = initial_state
    ent = (await _compile_unbound_switches(config_entry, coordinator, initial_state))[0]
    missing_state: dict[str, Any] = {"unbound_blocklist": {"legacy": {}}}
    # use PHCC-provided hass fixture
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(missing_state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    stub_async_write_ha_state(ent)
    ent._handle_coordinator_update()
    assert ent.available is False


@pytest.mark.asyncio
async def test_unbound_skips_update_when_delay_set(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """When delay_update is set, the unbound handler should skip updating state.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    # coordinator contains enabled blocklist; handler would normally set is_on True
    state = {"unbound_blocklist": {"legacy": {"enabled": "1"}}}
    coordinator.data = state
    ent = (await _compile_unbound_switches(config_entry, coordinator, state))[0]

    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    stub_async_write_ha_state(ent)

    # set initial known state that should NOT be changed while delay flag is set
    ent._attr_is_on = False
    ent._available = True
    # simulate a recent turn_on/off action that sets the delay
    ent._delay_update = True

    # call the handler; because delay is set, it should return early and not flip is_on
    ent._handle_coordinator_update()
    assert ent.is_on is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "compile_fn", "state", "selector", "options"),
    [
        (
            "unbound",
            _compile_unbound_switches,
            {"unbound_blocklist": {"legacy": {"enabled": "1"}}},
            "first",
            {CONF_SYNC_UNBOUND: True},
        ),
        (
            "service",
            _compile_service_switches,
            {
                "services": [
                    {
                        "id": "svcD",
                        "name": "svcD",
                        "description": "SvcD",
                        "locked": 0,
                        "status": True,
                    }
                ]
            },
            "first",
            {CONF_SYNC_SERVICES: True},
        ),
        (
            "vpn",
            _compile_vpn_switches,
            {
                "openvpn": {"clients": {"v1": {"enabled": True, "name": "V1"}}},
                "wireguard": {"clients": {}, "servers": {}},
            },
            "endswith:v1",
            {CONF_SYNC_VPN: True},
        ),
    ],
)
async def test_delay_skips_update_parametrized(
    kind: Any,
    compile_fn: Any,
    state: MutableMapping[str, Any],
    selector: Any,
    options: Any,
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parametrized test asserting handlers return early when delay_update is set.

    Args:
        kind (Any): VPN entity kind selected by the parameterized case.
        compile_fn (Any): Entity compiler exercised by the parameterized case.
        state (MutableMapping[str, Any]): Coordinator payload used for this test scenario.
        selector (Any): Selector used to locate the compiled entity under test.
        options (Any): Config-entry options controlling entity compilation.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"}, options=options
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    coordinator.data = state
    ents = await compile_fn(config_entry, coordinator, state)
    assert len(ents) >= 1

    if selector.startswith("endswith:"):
        suffix = selector.split(":", 1)[1]
        ent = next(e for e in ents if e.entity_description.key.endswith(suffix))
    else:
        ent = ents[0]

    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    # entity id setup varies; prefer unique_id when present
    unique = getattr(ent, "_attr_unique_id", None)
    ent.entity_id = f"switch.{unique or ent.entity_description.key}"
    stub_async_write_ha_state(ent)

    # set initial known state that should NOT be changed while delay flag is set
    ent._attr_is_on = False
    ent._available = True
    ent._delay_update = True

    ent._handle_coordinator_update()
    assert ent.is_on is False


@pytest.mark.asyncio
async def test_nat_rule_switch_delay_skips_update(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Verify delayed NAT updates return early without mutating state.

    Args:
        coordinator (MagicMock): Mock OPNsense coordinator fixture.
        ph_hass (Any): Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for Home Assistant config
            entries.
    """
    state = {
        "firewall": {
            "nat": {
                "source_nat": {
                    "nat1": {
                        "uuid": "nat1",
                        "description": "Source NAT Rule",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                }
            }
        }
    }
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"},
        options={CONF_SYNC_FIREWALL_AND_NAT: True},
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state

    ents = await _compile_nat_source_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 1

    ent = ents[0]
    ent.hass = ph_hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    stub_async_write_ha_state(ent)
    ent._attr_is_on = False
    ent._available = True
    ent._delay_update = True

    ent._handle_coordinator_update()

    assert ent.is_on is False
    assert ent.available is True


@pytest.mark.asyncio
async def test_nat_rule_switch_missing_rule_marks_unavailable(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Verify a missing NAT rule marks the switch unavailable.

    Args:
        coordinator (MagicMock): Mock OPNsense coordinator fixture.
        ph_hass (Any): Home Assistant test instance.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for Home Assistant config
            entries.
    """
    state: dict[str, Any] = {"firewall": {"nat": {"source_nat": {}}}}
    desc = SwitchEntityDescription(key="firewall.nat.source_nat.missing", name="Missing")
    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"},
        options={CONF_SYNC_FIREWALL_AND_NAT: True},
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseNATRuleSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    ent.hass = ph_hass
    ent.coordinator = make_coord(state)
    ent.entity_id = "switch.missing_nat_rule"
    stub_async_write_ha_state(ent)
    ent._available = True

    ent._handle_coordinator_update()

    assert ent.available is False


@pytest.mark.asyncio
async def test_compile_helpers_bad_input(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Compilation helpers return empty lists on bad/non-mapping input.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    # non-mapping state
    bad_state = cast("MutableMapping[str, Any]", None)
    assert await _compile_service_switches(config_entry, coordinator, bad_state) == []
    assert await _compile_unbound_switches(config_entry, coordinator, bad_state) == []


@pytest.mark.asyncio
async def test_async_setup_entry_missing_state(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Async setup should handle missing coordinator state without adding entities.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup so the test can count them.

        Args:
            entities (Iterable[Any]): Sequence of switch entities added by ``async_setup_entry``.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["len"] = len(list(entities))

    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    # coordinator returns non-mapping
    coordinator.data = None
    hass = ph_hass
    await switch_mod.async_setup_entry(
        hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )
    # should not have added entities
    assert calls.get("len") is None


@pytest.mark.asyncio
async def test_switch_handle_error_sets_unavailable(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service handler marks entity unavailable when rule lookup returns non-mapping values.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    hass_local = MagicMock(spec=HomeAssistant)
    loop = asyncio.new_event_loop()
    try:
        hass_local.loop = loop
        hass_local.data = {}

        config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
        setattr(config_entry.runtime_data, COORDINATOR, coordinator)
        ent = OPNsenseServiceSwitch(
            config_entry=config_entry,
            coordinator=coordinator,
            entity_description=SwitchEntityDescription(
                key="service.svc1.status",
                name="Svc",
            ),
        )
        ent.hass = hass_local
        ent.coordinator = make_coord({})
        ent.entity_id = "switch.svc"
        object.__setattr__(ent, "async_write_ha_state", lambda: None)

        def _fake_get_service() -> MutableMapping[str, Any] | None:
            """Return a non-mapping value to exercise service error handling.

            Returns:
                MutableMapping[str, Any] | None: Deliberately invalid service payload for error handling.
            """
            return cast("MutableMapping[str, Any] | None", 5)

        object.__setattr__(ent, "_opnsense_get_service", cast("Any", _fake_get_service))

        # Exercise the update logic and verify the entity transitions to unavailable.
        ent._handle_coordinator_update()
        assert ent.available is False
    finally:
        # make sure we close the loop created for this test
        with contextlib.suppress(RuntimeError):
            loop.close()


def test_service_switch_missing_service_marks_unavailable(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service switch should clear stale availability when the service disappears.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseServiceSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key="service.svc1.status", name="Svc"),
    )
    coordinator.data = {"services": []}
    ent.entity_id = "switch.svc"
    writes = 0

    def collect_write() -> None:
        """Count Home Assistant state writes."""
        nonlocal writes
        writes += 1

    object.__setattr__(ent, "async_write_ha_state", collect_write)
    ent._available = True

    ent._handle_coordinator_update()

    assert ent.available is False
    assert writes == 1


@pytest.mark.parametrize(
    ("entity", "state"),
    [
        (
            OPNsenseFirewallRuleSwitch,
            {"firewall": "not-a-mapping"},
        ),
        (
            OPNsenseNATRuleSwitch,
            {"firewall": {"nat": "not-a-mapping"}},
        ),
        (
            OPNsenseServiceSwitch,
            {"services": "not-a-list"},
        ),
        (
            OPNsenseUnboundBlocklistSwitchLegacy,
            {"unbound_blocklist": "not-a-mapping"},
        ),
        (
            OPNsenseUnboundBlocklistSwitch,
            {"unbound_blocklist": "not-a-mapping"},
        ),
        (
            OPNsenseVPNSwitch,
            {"openvpn": "not-a-mapping"},
        ),
        pytest.param(
            OPNsenseVPNSwitch,
            {"openvpn": {"clients": "not-a-mapping"}},
            id="vpn-clients-not-mapping",
        ),
    ],
)
def test_switch_handlers_fail_closed_for_malformed_nested_payloads(
    entity: type[
        OPNsenseFirewallRuleSwitch
        | OPNsenseNATRuleSwitch
        | OPNsenseServiceSwitch
        | OPNsenseUnboundBlocklistSwitchLegacy
        | OPNsenseUnboundBlocklistSwitch
        | OPNsenseVPNSwitch
    ],
    state: dict[str, Any],
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Switch handlers should mark unavailable instead of raising on malformed payloads.

    Args:
        entity (type[OPNsenseFirewallRuleSwitch | OPNsenseNATRuleSwitch | OPNsenseServiceSwitch | OPNsenseUnboundBlocklistSwitchLegacy | OPNsenseUnboundBlocklistSwitch | OPNsenseVPNSwitch]): Entity class exercised by the parameterized switch scenario.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    keys = {
        OPNsenseFirewallRuleSwitch: "firewall.rule.r1",
        OPNsenseNATRuleSwitch: "firewall.nat.source_nat.n1",
        OPNsenseServiceSwitch: "service.svc1.status",
        OPNsenseUnboundBlocklistSwitchLegacy: "unbound.dnsbl.legacy",
        OPNsenseUnboundBlocklistSwitch: "unbound_blocklist.switch.u1",
        OPNsenseVPNSwitch: "openvpn.clients.c1",
    }
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state
    ent = entity(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key=keys[entity], name="Malformed"),
    )
    ent.entity_id = "switch.malformed"
    writes = 0

    def collect_write() -> None:
        """Count Home Assistant state writes."""
        nonlocal writes
        writes += 1

    object.__setattr__(ent, "async_write_ha_state", collect_write)
    ent._available = True

    ent._handle_coordinator_update()

    assert ent.available is False
    assert writes == 1


@pytest.mark.parametrize(
    ("entity", "key", "state"),
    [
        pytest.param(
            OPNsenseFirewallRuleSwitch,
            "firewall.rule.r1",
            {"firewall": {"rules": {"r1": "not-a-mapping"}}},
            id="firewall-rule-not-mapping",
        ),
        pytest.param(
            OPNsenseNATRuleSwitch,
            "firewall.nat.source_nat.n1",
            {"firewall": {"nat": {"source_nat": {"n1": "not-a-mapping"}}}},
            id="nat-rule-not-mapping",
        ),
        pytest.param(
            OPNsenseUnboundBlocklistSwitch,
            "unbound_blocklist.switch.u1",
            [],
            id="unbound-state-not-mapping",
        ),
    ],
)
def test_switch_handlers_fail_closed_for_missing_mapping_entries(
    entity: type[
        OPNsenseFirewallRuleSwitch | OPNsenseNATRuleSwitch | OPNsenseUnboundBlocklistSwitch
    ],
    key: str,
    state: Any,
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Switch handlers should mark unavailable when expected entries are malformed.

    Args:
        entity (type[OPNsenseFirewallRuleSwitch | OPNsenseNATRuleSwitch | OPNsenseUnboundBlocklistSwitch]): Entity class exercised by the parameterized switch scenario.
        key (str): Entity or payload key exercised by the parameterized case.
        state (Any): Coordinator payload used for this test scenario.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state
    ent = entity(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key=key, name="Malformed Entry"),
    )
    ent.entity_id = "switch.malformed_entry"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._handle_coordinator_update()

    assert ent.available is False


@pytest.mark.parametrize(
    ("entity", "key", "state"),
    [
        pytest.param(
            OPNsenseFirewallRuleSwitch,
            "firewall.rule.r1",
            {"firewall": {"rules": {"r1": None}}},
            id="firewall-rule-get-raises",
        ),
        pytest.param(
            OPNsenseNATRuleSwitch,
            "firewall.nat.source_nat.n1",
            {"firewall": {"nat": {"source_nat": {"n1": None}}}},
            id="nat-rule-get-raises",
        ),
    ],
)
def test_rule_switch_handlers_fail_closed_when_enabled_lookup_raises(
    entity: type[OPNsenseFirewallRuleSwitch | OPNsenseNATRuleSwitch],
    key: str,
    state: dict[str, Any],
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Rule switches should be unavailable when reading the enabled flag fails.

    Args:
        entity (type[OPNsenseFirewallRuleSwitch | OPNsenseNATRuleSwitch]): Entity class exercised by the parameterized switch scenario.
        key (str): Entity or payload key exercised by the parameterized case.
        state (dict[str, Any]): Coordinator payload used for this test scenario.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """

    class BrokenRule(dict):
        def __init__(self) -> None:
            """Initialize a truthy mapping whose reads fail."""
            super().__init__({"enabled": "1"})

        def get(self, *args: Any, **kwargs: Any) -> Any:
            """Raise ``TypeError`` when the handler reads the enabled flag.

            Args:
                args (Any): Additional positional arguments accepted by the test double.
                kwargs (Any): Additional keyword arguments accepted by the test double.

            Returns:
                Any: Mock coordinator configured with the supplied payload.

            Raises:
                TypeError: Always raised to simulate a failed enabled-flag lookup.
            """
            raise TypeError("simulated")

    if entity is OPNsenseFirewallRuleSwitch:
        state["firewall"]["rules"]["r1"] = BrokenRule()
    else:
        state["firewall"]["nat"]["source_nat"]["n1"] = BrokenRule()

    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state
    ent = entity(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key=key, name="Broken Rule"),
    )
    ent.entity_id = "switch.broken_rule"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._handle_coordinator_update()

    assert ent.available is False


@pytest.mark.asyncio
async def test_service_switch_malformed_services_container_on_update(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service switch should become unavailable when services container becomes malformed.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    hass_local = MagicMock(spec=HomeAssistant)
    loop = asyncio.new_event_loop()
    try:
        hass_local.loop = loop
        hass_local.data = {}

        config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
        coordinator.data = {"services": [{"id": "svc1", "name": "svc1", "status": True}]}
        setattr(config_entry.runtime_data, COORDINATOR, coordinator)
        ent = OPNsenseServiceSwitch(
            config_entry=config_entry,
            coordinator=coordinator,
            entity_description=SwitchEntityDescription(
                key="service.svc1.status",
                name="Svc",
            ),
        )
        ent.hass = hass_local
        ent.entity_id = "switch.svc"
        object.__setattr__(ent, "async_write_ha_state", lambda: None)

        ent._handle_coordinator_update()
        assert ent.available is True
        assert ent.is_on is True

        coordinator.data = {"services": "bad-services"}
        ent._handle_coordinator_update()
        assert ent.available is False
    finally:
        # make sure we close the loop created for this test
        with contextlib.suppress(RuntimeError):
            loop.close()


def test_entity_icons(make_config_entry: Callable[..., MockConfigEntry]) -> None:
    """Switch entities expose the correct platform icons based on type.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # firewall icon
    f_desc = SwitchEntityDescription(key="firewall.rule.r1", name="Firewall")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, None)
    f_ent = OPNsenseFirewallRuleSwitch(
        config_entry=config_entry,
        coordinator=make_coord({}),
        entity_description=f_desc,
    )
    f_ent._attr_is_on = True
    f_ent._available = True
    assert f_ent.icon == "mdi:play-network"

    # nat icon
    n_desc = SwitchEntityDescription(key="firewall.nat.source_nat.n1", name="NAT")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, None)
    n_ent = OPNsenseNATRuleSwitch(
        config_entry=config_entry,
        coordinator=make_coord({}),
        entity_description=n_desc,
    )
    n_ent._attr_is_on = True
    n_ent._available = True
    assert n_ent.icon == "mdi:network"

    # service icon
    s_desc = SwitchEntityDescription(key="service.s1.status", name="Svc")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, None)
    s_ent = OPNsenseServiceSwitch(
        config_entry=config_entry,
        coordinator=make_coord({}),
        entity_description=s_desc,
    )
    s_ent._attr_is_on = True
    s_ent._available = True
    assert s_ent.icon == "mdi:application-cog"


@pytest.mark.parametrize(
    ("state", "entity_key", "expect_name", "toggle_return", "expect_on"),
    [
        (
            {
                "openvpn": {
                    "clients": {
                        "c1": {
                            "enabled": True,
                            "name": "C1",
                            "uuid": "c1",
                            "connected_servers": 1,
                            "servers": {},
                        }
                    }
                },
                "wireguard": {"clients": {}, "servers": {}},
            },
            "openvpn.clients.c1",
            "C1",
            True,
            True,
        ),
        (
            {
                "openvpn": {
                    "servers": {
                        "srv1": {
                            "enabled": True,
                            "name": "S1",
                            "uuid": "srv1",
                            "status": "up",
                            "clients": {},
                        }
                    }
                },
                "wireguard": {"clients": {}, "servers": {}},
            },
            "openvpn.servers.srv1",
            "S1",
            True,
            True,
        ),
        (
            {
                "openvpn": {
                    "clients": {
                        "cfail": {"enabled": False, "name": "Cfail", "uuid": "cfail", "servers": {}}
                    }
                },
                "wireguard": {"clients": {}, "servers": {}},
            },
            "openvpn.clients.cfail",
            "Cfail",
            False,
            False,
        ),
    ],
)
@pytest.mark.asyncio
async def test_vpn_toggle_parametrized(
    coordinator: MagicMock,
    ph_hass: Any,
    state: MutableMapping[str, Any],
    entity_key: str,
    expect_name: Any,
    toggle_return: Any,
    expect_on: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Parameterized VPN client/server/toggle behaviors. Covers: client present and toggle succeeds, server present and toggle succeeds, and client toggle failure (should not set is_on).

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        state (MutableMapping[str, Any]): Coordinator payload used for this test scenario.
        entity_key (str): Entity description key selected for the scenario.
        expect_name (Any): Expected entity name for the scenario.
        toggle_return (Any): Return value produced by the mocked toggle operation.
        expect_on (Any): Expected on-state asserted after the switch action.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state
    ents = await _compile_vpn_switches(config_entry, coordinator, state)

    ent = next((e for e in ents if e.entity_description.key == entity_key), None)
    assert ent is not None
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    # attach a client and set its toggle_vpn_instance to a simple AsyncMock
    # that returns the desired toggle_return value for the test case.
    ent._client = MagicMock()
    ent._client.toggle_vpn_instance = AsyncMock(return_value=toggle_return)

    ent._handle_coordinator_update()
    assert ent.available is True
    # when available, name should be present for created entities
    if expect_name:
        assert ent.extra_state_attributes.get("name") == expect_name

    # try toggle: the explicit target is sent regardless of the cached state
    await ent.async_turn_on()
    assert ent.is_on is expect_on
    ent._client.toggle_vpn_instance.assert_awaited_once_with(
        ent._vpn_type, ent._clients_servers, ent._uuid, toggle_on_off="on"
    )


@pytest.mark.asyncio
async def test_compile_service_skips_locked(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service compilation skips locked and malformed services.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    state = {
        "services": [
            object(),
            {"id": "s1", "name": "one", "locked": 1, "status": True},
            {"id": "s2", "name": "two", "locked": 0, "status": False},
        ]
    }
    coordinator.data = state
    ents = await _compile_service_switches(config_entry, coordinator, state)
    keys = {entity.entity_description.key for entity in ents}
    assert "service.s2.status" in keys
    assert "service.s1.status" not in keys
    assert len(ents) == 1


def test_firewall_rule_description_normalizes_non_string_interface() -> None:
    """Firewall rule descriptions should normalize non-string interfaces to Floating."""
    description = switch_mod._build_firewall_rule_switch_description(
        "r1",
        {"uuid": "r1", "description": "Test", "%interface": ["lan", "wan"]},
    )

    assert description.key == "firewall.rule.r1"
    assert description.name == "Firewall: Floating: Test"


@pytest.mark.asyncio
async def test_async_setup_entry_respects_config_flags(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Async setup respects per-entry configuration flags when creating entities.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Record how many entities setup created for the enabled platforms.

        Args:
            entities (Iterable[Any]): Entities emitted by ``async_setup_entry`` for this config.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["len"] = len(list(entities))

    # create config where only unbound is enabled
    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: True,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    # coordinator.data can be minimal; include a legacy payload so unbound is compiled
    coordinator.data = {"unbound_blocklist": {"legacy": {"enabled": "1"}}}
    # run the async setup
    hass = ph_hass
    await switch_mod.async_setup_entry(
        hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )
    # since only unbound is enabled, expect 1 entity
    assert calls.get("len") == 1


@pytest.mark.parametrize(
    ("client_payload", "expected_name"),
    [
        ({"description": "Remote Access", "enabled": True}, "OpenVPN Client Remote Access"),
        ({"enabled": True}, "OpenVPN Client client-uuid"),
    ],
)
@pytest.mark.asyncio
async def test_async_setup_entry_uses_vpn_description_or_uuid_when_name_is_missing(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
    client_payload: dict[str, Any],
    expected_name: str,
) -> None:
    """Missing VPN names should fall back to description or the instance UUID.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        client_payload (dict[str, Any]): Payload returned by the mocked client operation.
        expected_name (str): Expected entity name asserted by the test.
    """
    coordinator.data = {
        "openvpn": {
            "clients": {"client-uuid": client_payload},
            "servers": {},
        },
        "wireguard": {"clients": {}, "servers": {}},
    }
    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: True,
            CONF_SYNC_UNBOUND: False,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture switch entities emitted by setup.

        Args:
            entities (Iterable[Any]): Switch entities emitted by setup.
            _update_before_add (bool): Whether HA should refresh entities before adding them.
        """
        created.extend(entities)

    await switch_mod.async_setup_entry(
        ph_hass,
        config_entry,
        cast("AddEntitiesCallback", add_entities),
    )

    vpn_switch = next(
        entity
        for entity in created
        if entity.entity_description.key == "openvpn.clients.client-uuid"
    )
    assert vpn_switch.entity_description.name == expected_name


@pytest.mark.asyncio
async def test_async_setup_entry_skips_malformed_switch_rows(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Malformed switch rows should not prevent valid switches from being created.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator.data = {
        "host_firmware_version": "25.7.8",
        "services": [
            "not-a-service",
            {"id": "svc", "description": "Valid Service", "locked": 0, "status": True},
        ],
        "openvpn": "not-openvpn-data",
        "wireguard": {"clients": "not-client-data", "servers": {"bad": "not-a-server"}},
        "unbound_blocklist": "not-unbound-data",
    }
    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: True,
            CONF_SYNC_VPN: True,
            CONF_SYNC_UNBOUND: True,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    created: list[Any] = []

    def add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture switch entities emitted by setup.

        Args:
            entities (Iterable[Any]): Switch entities emitted by setup.
            _update_before_add (bool): Whether HA should refresh entities before adding them.
        """
        created.extend(entities)

    await switch_mod.async_setup_entry(
        ph_hass,
        config_entry,
        cast("AddEntitiesCallback", add_entities),
    )

    assert [entity.entity_description.key for entity in created] == ["service.svc.status"]


@pytest.mark.parametrize(
    ("compile_helper", "state"),
    [
        (_compile_unbound_switches, []),
        (_compile_unbound_switches, {ATTR_UNBOUND_BLOCKLIST: {"bad-row": "bad-row"}}),
    ],
)
async def test_dynamic_switch_compile_helpers_skip_malformed_containers(
    make_config_entry: Callable[..., MockConfigEntry],
    compile_helper: Callable[[MockConfigEntry, OPNsenseDataUpdateCoordinator, Any], Any],
    state: Any,
) -> None:
    """Malformed dynamic switch containers should compile to no entities.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        compile_helper (Callable[[MockConfigEntry, OPNsenseDataUpdateCoordinator, Any], Any]): Helper used to compile entities from the coordinator payload.
        state (Any): Coordinator payload used for this test scenario.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    coordinator = MagicMock(spec=OPNsenseDataUpdateCoordinator)
    coordinator.data = state

    assert await compile_helper(config_entry, coordinator, state) == []


@pytest.mark.asyncio
async def test_async_setup_entry_unbound_skips_when_firmware_unparseable(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Unparsable firmware should use runtime Unbound state shape for setup.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: True,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = {
        "unbound_blocklist": {"legacy": {"enabled": "1"}},
        "host_firmware_version": object(),
    }

    await switch_mod.async_setup_entry(
        ph_hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    assert len(calls.get("entities", [])) == 1


@pytest.mark.asyncio
async def test_async_setup_entry_unbound_uses_state_shape_for_unknown_firmware_extended(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Unknown firmware should allow extended Unbound switches when decisive state exists.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: True,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = {
        "unbound_blocklist": {
            "u1": {"enabled": "1", "description": "One"},
            "u2": {"enabled": "0", "description": "Two"},
        },
        "host_firmware_version": object(),
    }

    await switch_mod.async_setup_entry(
        ph_hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    assert len(calls.get("entities", [])) == 2


@pytest.mark.asyncio
async def test_async_setup_entry_unbound_skips_when_firmware_unparseable_and_no_state(
    coordinator: MagicMock,
    ph_hass: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Unknown firmware should skip Unbound switches without decisive state.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    calls: dict[str, list[Any]] = {}

    def fake_add_entities(entities: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture entities emitted by setup for assertion.

        Args:
            entities (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        calls["entities"] = list(entities)

    config_entry = make_config_entry(
        data={
            CONF_DEVICE_UNIQUE_ID: "dev1",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: False,
            CONF_SYNC_VPN: False,
            CONF_SYNC_UNBOUND: True,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = {"host_firmware_version": object()}

    await switch_mod.async_setup_entry(
        ph_hass, config_entry, cast("AddEntitiesCallback", fake_add_entities)
    )

    assert calls.get("entities") == []


@pytest.mark.asyncio
async def test_vpn_servers_properties_and_toggle(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPN server switches expose properties and support toggle behavior.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    # create a server entry with many properties
    server = {
        "enabled": True,
        "name": "S1",
        "uuid": "srv1",
        "status": "up",
        "connected_clients": 2,
        "endpoint": "1.2.3.4",
        "interface": "igb0",
        "dev_type": "tun",
        "pubkey": "abc",
        "tunnel_addresses": ["10.0.0.1"],
        "dns_servers": ["8.8.8.8"],
        "latest_handshake": 12345,
        "clients": {"c1": {}},
    }
    state = {"openvpn": {"servers": {"srv1": server}}, "wireguard": {"clients": {}, "servers": {}}}
    coordinator.data = state

    # Use public setup to create switches and find the server entity
    created: list = []

    async def run_setup() -> None:
        """Run the public setup flow and collect the created switch entities."""

        def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
            """Collect the switch entities created by ``async_setup_entry``.

            Args:
                ents (Iterable[Any]): Sequence of switch entities emitted by setup.
                _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
            """
            created.extend(ents)

        await switch_mod.async_setup_entry(
            MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities)
        )

    await run_setup()
    # find the server entity
    server_ent = next(e for e in created if e.entity_description.key.startswith("openvpn.servers."))
    hass = ph_hass
    server_ent.hass = hass
    server_ent.coordinator = make_coord(state)
    server_ent.entity_id = f"switch.{server_ent.entity_description.key}"
    stub_async_write_ha_state(server_ent)
    server_ent._client = MagicMock()
    server_ent._client.toggle_vpn_instance = AsyncMock(return_value=True)

    server_ent._handle_coordinator_update()
    assert server_ent.available is True
    # properties populated
    assert server_ent.extra_state_attributes.get("name") == "S1"
    assert server_ent.extra_state_attributes.get("endpoint") == "1.2.3.4"
    assert "interface" in server_ent.extra_state_attributes

    # test toggle when currently off
    await server_ent.async_turn_on()
    assert server_ent.is_on is True

    # a cached on state must not suppress the explicit command
    server_ent._client.toggle_vpn_instance = AsyncMock(return_value=True)
    server_ent._attr_is_on = True
    await server_ent.async_turn_on()
    server_ent._client.toggle_vpn_instance.assert_awaited_once_with(
        server_ent._vpn_type,
        server_ent._clients_servers,
        server_ent._uuid,
        toggle_on_off="on",
    )


@pytest.mark.asyncio
async def test_unbound_turn_on_off_failure_logs(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Unbound turn on/off failures are handled without raising and leave state unchanged.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    dnsbl = {"enabled": "0", "safesearch": "0"}
    state = {"unbound_blocklist": {"legacy": dnsbl}}
    coordinator.data = state
    ent = (await _compile_unbound_switches(config_entry, coordinator, state))[0]
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    # simulate client failure
    ent._client = MagicMock()
    ent._client.enable_unbound_blocklist = AsyncMock(return_value=False)
    ent._client.disable_unbound_blocklist = AsyncMock(return_value=False)
    await ent.async_turn_on()
    # still should not raise and is_on remains False
    assert ent.is_on is False
    await ent.async_turn_off()
    assert ent.is_on is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("compile_fn", "state", "client_attr", "turn_method", "expect_is_on"),
    [
        (
            _compile_service_switches,
            {"services": [{"id": "svcX", "name": "svcX", "locked": 0, "status": False}]},
            ("start_service", "stop_service"),
            "async_turn_on",
            False,
        ),
        (
            _compile_unbound_switches,
            {"unbound_blocklist": {"legacy": {"enabled": "0", "safesearch": "0"}}},
            ("enable_unbound_blocklist", "disable_unbound_blocklist"),
            "async_turn_on",
            False,
        ),
    ],
)
async def test_client_failure_does_not_set_on(
    coordinator: MagicMock,
    ph_hass: Any,
    compile_fn: Any,
    state: MutableMapping[str, Any],
    client_attr: Any,
    turn_method: Any,
    expect_is_on: Any,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Generic test to ensure failing client methods (return False) don't flip is_on.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        compile_fn (Any): Entity compiler exercised by the parameterized case.
        state (MutableMapping[str, Any]): Coordinator payload used for this test scenario.
        client_attr (Any): Client attribute inspected by the test.
        turn_method (Any): Switch action method invoked by the parameterized case.
        expect_is_on (Any): Expected result of the switch is_on property.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = state
    ents = await compile_fn(config_entry, coordinator, state)
    ent = ents[0]
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    # Ensure service data is populated from coordinator so the turn method
    # exercises the client call path (otherwise _client won't be invoked).
    ent._handle_coordinator_update()

    # attach failing client methods
    ent._client = MagicMock()
    setattr(ent._client, client_attr[0], AsyncMock(return_value=False))
    setattr(ent._client, client_attr[1], AsyncMock(return_value=False))
    # call the turn method and assert is_on unchanged/False
    # capture whether entity was already in the requested state so we can
    # assert the client is not called in that case
    already_on = ent.is_on
    await getattr(ent, turn_method)()
    assert ent.is_on is expect_is_on
    method = getattr(ent._client, client_attr[0])
    if already_on:
        # when already matching the requested action, client should not be called
        assert method.await_count == 0
    else:
        # otherwise the client should have been awaited exactly once
        method.assert_awaited_once()


@pytest.mark.asyncio
async def test_compile_vpn_with_non_mapping_state(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPN compilation returns empty list when provided non-mapping state.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    # non-mapping state should result in []
    assert (
        await _compile_vpn_switches(
            config_entry, coordinator, cast("MutableMapping[str, Any]", None)
        )
        == []
    )


def test_vpn_handle_coordinator_update_state_not_mapping(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPN entity becomes unavailable if coordinator.data is not a mapping.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # Create a VPN entity and simulate coordinator.data not being a mapping
    desc = SwitchEntityDescription(key="openvpn.clients.c1", name="VPNC")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    # coordinator.data is None -> unavailable
    coordinator.data = None
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()
    assert ent.available is False


@pytest.mark.asyncio
async def test_compile_vpn_wireguard_variations(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Ensure wireguard clients and servers compile into switches properly.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    state = {
        "wireguard": {
            "clients": {"c1": {"enabled": True, "name": "Client1", "uuid": "c1"}},
            "servers": {"s1": {"enabled": False, "name": "Server1", "uuid": "s1"}},
        }
    }
    coordinator.data = state
    ents = await _compile_vpn_switches(config_entry, coordinator, state)
    # should include both client and server entries
    assert any(e.entity_description.key.startswith("wireguard.clients.") for e in ents)
    assert any(e.entity_description.key.startswith("wireguard.servers.") for e in ents)
    hass = ph_hass
    for vpn in ents:
        vpn.hass = hass
        vpn.coordinator = make_coord(state)
        vpn.entity_id = f"switch.{vpn.entity_description.key}"
        stub_async_write_ha_state(vpn)
        vpn._client = MagicMock()
        vpn._client.toggle_vpn_instance = AsyncMock(return_value=True)
        vpn._handle_coordinator_update()
        # available should be a boolean; ensures handler ran without raising
        assert isinstance(vpn.available, bool)


@pytest.mark.asyncio
async def test_compile_vpn_switches_builds_ipsec_connection_switches(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Configured IPsec connections compile into switches; legacy sessions do not.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    state = {
        "ipsec": {
            "connections": {
                "ike-on": {"uuid": "ike-on", "name": "Site A", "enabled": True},
                "ike-off": {"uuid": "ike-off", "name": "Site B", "enabled": False},
                "con1": {"uuid": "con1", "name": "Legacy", "enabled": None},
            }
        }
    }

    ents = await _compile_vpn_switches(config_entry, coordinator, state)

    names = {e.entity_description.key: e.entity_description.name for e in ents}
    assert names == {
        "ipsec.connections.ike-on": "IPsec Connection Site A",
        "ipsec.connections.ike-off": "IPsec Connection Site B",
    }
    assert switch_mod._vpn_switch_rows_are_complete(state) is True


@pytest.mark.parametrize(
    ("connection", "expected_available", "expected_is_on"),
    [
        (
            {
                "uuid": "ike-1",
                "name": "Site A",
                "enabled": True,
                "status": "connected",
                "remote_addrs": "203.0.113.5",
            },
            True,
            True,
        ),
        ({"uuid": "ike-1", "name": "Site A", "enabled": False}, True, False),
        ({"uuid": "ike-1", "name": "Site A", "enabled": None}, False, None),
        ({"uuid": "ike-1", "name": "Site A"}, False, None),
    ],
)
def test_ipsec_connection_switch_follows_enabled_state(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
    connection: dict[str, Any],
    expected_available: bool,
    expected_is_on: bool | None,
) -> None:
    """IPsec connection switches mirror ``enabled`` and go unavailable when it is unknown.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        connection (dict[str, Any]): IPsec connection row from aiopnsense.
        expected_available (bool): Whether the switch should be available.
        expected_is_on (bool | None): Expected switch state when available.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    coordinator.data = {"ipsec": {"connections": {"ike-1": connection}}}
    switch = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(
            key="ipsec.connections.ike-1", name="IPsec Connection Site A"
        ),
    )
    switch.hass = MagicMock()
    switch.entity_id = "switch.ipsec_connection_site_a"
    stub_async_write_ha_state(switch)

    switch._handle_coordinator_update()

    assert switch.available is expected_available
    if expected_available:
        assert switch.is_on is expected_is_on
        attrs = switch.extra_state_attributes
        assert attrs is not None
        assert attrs["uuid"] == "ike-1"
        if connection.get("status"):
            assert attrs["status"] == "connected"
            assert attrs["remote_addrs"] == "203.0.113.5"


def test_vpn_instance_non_mapping_sets_unavailable(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPN instance that's not a mapping should mark the entity unavailable.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="openvpn.clients.c1", name="VPNC")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    # set a mapping where instance is not a mapping
    coordinator.data = {
        "openvpn": {"clients": {"c1": "not-a-dict"}},
        "wireguard": {"clients": {}, "servers": {}},
    }
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._handle_coordinator_update()
    assert ent.available is False


def test_vpn_handle_numeric_string_uuid_looks_up_string_key(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Numeric-style UUIDs are resolved without coercing coordinator keys.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="openvpn.clients.1", name="VPN1")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseVPNSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=desc,
    )
    coordinator.data = {
        "openvpn": {
            "clients": {"1": {"enabled": True, "name": "Client1", "uuid": "1"}},
        },
        "wireguard": {"clients": {}, "servers": {}},
    }
    ent.coordinator = make_coord(coordinator.data)
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._handle_coordinator_update()
    assert ent.available is True
    assert ent.is_on is True


@pytest.mark.asyncio
async def test_service_async_turn_on_off_failure(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service start/stop failures do not set the switch on or crash.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    state = {"services": [{"id": "svcX", "name": "svcX", "locked": 0, "status": False}]}
    coordinator.data = state
    ents = await _compile_service_switches(config_entry, coordinator, state)
    ent: OPNsenseServiceSwitch = ents[0]
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    # simulate failure to start/stop
    ent._client = MagicMock()
    ent._client.start_service = AsyncMock(return_value=False)
    ent._client.stop_service = AsyncMock(return_value=False)
    await ent.async_turn_on()
    assert ent.is_on is False
    await ent.async_turn_off()
    assert ent.is_on is False


@pytest.mark.asyncio
async def test_vpn_toggle_failure_does_not_set_on(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """VPN toggle failure should not set the switch state to on.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    client = {"enabled": False, "name": "Cfail", "uuid": "cfail", "servers": {}}
    state = {"openvpn": {"clients": {"cfail": client}}, "wireguard": {"clients": {}, "servers": {}}}
    coordinator.data = state
    ents = await _compile_vpn_switches(config_entry, coordinator, state)
    ent = next(e for e in ents if e.entity_description.key.endswith("cfail"))
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)
    ent._client = MagicMock()
    ent._client.toggle_vpn_instance = AsyncMock(return_value=False)
    # attempt to turn on should not set is_on when client returns False
    await ent.async_turn_on()
    assert ent.is_on is False


@pytest.mark.asyncio
async def test_service_locked_skipped(make_config_entry: Callable[..., MockConfigEntry]) -> None:
    """Locked services are omitted from compiled switch lists.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({})
    setattr(config_entry.runtime_data, COORDINATOR, None)
    coordinator = make_coord({})
    # service with locked=1 should be skipped
    state = {"services": [{"id": "s1", "name": "svc", "locked": 1}]}
    coordinator.data = state
    ents = await _compile_service_switches(config_entry, coordinator, state)
    assert ents == []


@pytest.mark.asyncio
async def test_vpn_entries_skip_non_mapping_and_missing_enabled(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VPN compilation skips entries that are non-mapping or missing 'enabled'.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({})
    setattr(config_entry.runtime_data, COORDINATOR, None)
    coordinator = make_coord({})
    # provide structure where instances are not mapping or missing 'enabled'
    state = {
        "openvpn": {"clients": {"c1": "not-a-mapping"}, "servers": {"s1": {}}},
        "wireguard": {"clients": {}, "servers": {}},
    }
    coordinator.data = state
    ents = await _compile_vpn_switches(config_entry, coordinator, state)
    # s1 missing 'enabled' should be skipped, c1 is not a mapping -> skipped
    assert ents == []


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError])
def test_vpn_handle_exceptions_sets_unavailable(
    exc_type: type[Exception],
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """VPN handler should mark entity unavailable when instance indexing raises exceptions.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="openvpn.clients.ex", name="VPNEx")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ent = OPNsenseVPNSwitch(
        config_entry=config_entry, coordinator=coordinator, entity_description=desc
    )
    ent.hass = MagicMock(spec=HomeAssistant)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    # instance must be a MutableMapping so the code reaches the try/except block;
    # create a dict subclass that raises when __getitem__ is used for ['enabled']
    class BadIndex(dict):
        def __getitem__(self, _k: Any) -> None:
            """Raise the parameterized exception when the VPN handler indexes the mapping.

            Args:
                _k (Any): Ignored mapping key accepted by the test double.

            Raises:
                exc_type: Always raised with the exception type selected by the test case.
            """
            raise exc_type("boom")

    # ensure coordinator.data returns a mapping with our bad instance
    coordinator.data = {
        "openvpn": {"clients": {"ex": BadIndex({})}},
        "wireguard": {"clients": {}, "servers": {}},
    }
    ent.coordinator = make_coord(coordinator.data)

    ent._handle_coordinator_update()
    assert ent.available is False


@pytest.mark.parametrize("exc_type", [TypeError, KeyError, AttributeError])
def test_service_handle_exceptions_sets_unavailable(
    exc_type: type[Exception],
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Service handler should mark entity unavailable when indexing raises exceptions.

    Args:
        exc_type (type[Exception]): Specific client exception raised by the failure scenario.
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="service.svcx.status", name="SvcEx")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ent = OPNsenseServiceSwitch(
        config_entry=config_entry, coordinator=coordinator, entity_description=desc
    )
    ent.hass = MagicMock(spec=HomeAssistant)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    # create an object that raises when __getitem__ is used (service[prop])
    class BadIndex(dict):
        def __getitem__(self, _k: Any) -> None:
            """Raise the parameterized exception when the service handler indexes the mapping.

            Args:
                _k (Any): Ignored mapping key accepted by the test double.

            Raises:
                exc_type: Always raised with the exception type selected by the test case.
            """
            raise exc_type("boom")

    # Ensure handler receives a mapping-like that raises on indexing
    object.__setattr__(ent, "_opnsense_get_service", lambda: BadIndex({}))
    ent._handle_coordinator_update()
    assert ent.available is False


def test_service_handle_malformed_payload_makes_switch_unavailable(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service switches should become unavailable when service payload becomes malformed.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    desc = SwitchEntityDescription(key="service.svc1.status", name="Svc")
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    ent = OPNsenseServiceSwitch(
        config_entry=config_entry, coordinator=coordinator, entity_description=desc
    )
    ent.hass = MagicMock(spec=HomeAssistant)
    ent.entity_id = f"switch.{ent.entity_description.key}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    coordinator.data = {"services": [{"id": "svc1", "status": True}]}
    ent._handle_coordinator_update()
    assert ent.available is True
    assert ent.is_on is True

    coordinator.data = {}
    ent._handle_coordinator_update()
    assert ent.available is False


@pytest.mark.asyncio
async def test_unbound_legacy_switch_toggle_failures(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Test unbound legacy switch handles client method failures.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    state = {"unbound_blocklist": {"legacy": {"enabled": "0"}}}
    coordinator.data = state
    ent = (await _compile_unbound_switches(config_entry, coordinator, state))[0]

    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    stub_async_write_ha_state(ent)

    # Mock client to return False (failure)
    ent._client = MagicMock()
    ent._client.enable_unbound_blocklist = AsyncMock(return_value=False)
    ent._client.disable_unbound_blocklist = AsyncMock(return_value=False)

    # Test turn_on failure - should not change state
    await ent.async_turn_on()
    assert ent.is_on is False  # Should remain off
    assert ent.delay_update is False  # Should not set delay

    # Update coordinator data to simulate successful previous state
    state["unbound_blocklist"]["legacy"]["enabled"] = "1"
    ent._handle_coordinator_update()

    # Test turn_off failure - should not change state
    await ent.async_turn_off()
    assert ent.is_on is True  # Should remain on
    assert ent.delay_update is False  # Should not set delay


@pytest.mark.asyncio
async def test_unbound_extended_switch_toggle_failures(
    coordinator: MagicMock, ph_hass: Any, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Test unbound extended switch handles client method failures.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    # create state with extended blocklist
    state = {
        "unbound_blocklist": {
            "u1": {"enabled": "0", "description": "One"},
        },
        "host_firmware_version": "25.7.8",
    }
    coordinator.data = state

    config_entry = make_config_entry(
        data={CONF_DEVICE_UNIQUE_ID: "dev1", "url": "http://example"}, title="OPNsenseTest"
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    ents = await _compile_unbound_switches(config_entry, coordinator, state)
    ent = next(e for e in ents if e.entity_description.key.endswith(".u1"))
    hass = ph_hass
    ent.hass = hass
    ent.coordinator = make_coord(state)
    ent.entity_id = f"switch.{ent._attr_unique_id}"
    stub_async_write_ha_state(ent)

    # Mock client to return False (failure)
    ent._client = MagicMock()
    ent._client.enable_unbound_blocklist = AsyncMock(return_value=False)
    ent._client.disable_unbound_blocklist = AsyncMock(return_value=False)

    # Test turn_on failure - should not change state
    await ent.async_turn_on()
    assert ent.is_on is False  # Should remain off
    assert ent.delay_update is False  # Should not set delay

    # Update coordinator data to simulate successful previous state
    unbound = state["unbound_blocklist"]
    assert isinstance(unbound, dict)
    u1 = unbound["u1"]
    assert isinstance(u1, dict)
    u1["enabled"] = "1"
    ent._handle_coordinator_update()

    # Test turn_off failure - should not change state
    await ent.async_turn_off()
    assert ent.is_on is True  # Should remain on
    assert ent.delay_update is False  # Should not set delay


@pytest.mark.asyncio
async def test_compile_firewall_rules_switches(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Test compilation of firewall rule switches for new API.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "rules": {
                "rule1": {
                    "uuid": "rule1",
                    "description": "Test Rule 1",
                    "%interface": "wan",
                    "enabled": "1",
                },
                "rule2": {
                    "uuid": "rule2",
                    "description": "Test Rule 2",
                    "%interface": "lan",
                    "enabled": "0",
                },
            }
        }
    }
    ents = await _compile_firewall_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 2
    assert isinstance(ents[0], OPNsenseFirewallRuleSwitch)
    assert isinstance(ents[1], OPNsenseFirewallRuleSwitch)
    assert ents[0].entity_description.key == "firewall.rule.rule1"
    assert ents[1].entity_description.key == "firewall.rule.rule2"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("if_value", "expected_interface"),
    [
        ("wan", "wan"),
        ("lan, opt1", "Floating"),
        ("lan,wan", "Floating"),
        ("", "Floating"),
    ],
)
async def test_firewall_rule_interface_name_override(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
    if_value: Any,
    expected_interface: Any,
) -> None:
    """Interface should be overridden to 'Floating' when multiple interfaces are present.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        if_value (Any): Interface identifier value supplied by the coordinator.
        expected_interface (Any): Expected interface identifier exposed by the entity.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "rules": {
                "r1": {
                    "uuid": "r1",
                    "description": "Test",
                    "%interface": if_value,
                    "enabled": "1",
                }
            }
        }
    }

    ents = await _compile_firewall_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 1
    ent = ents[0]
    assert isinstance(ent, OPNsenseFirewallRuleSwitch)
    assert ent.entity_description.name == f"Firewall: {expected_interface}: Test"


@pytest.mark.asyncio
async def test_firewall_rule_uses_interface_key_if_no_percent_key(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """If "%interface" is missing, the "interface" key should be used.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "rules": {
                "r1": {
                    "uuid": "r1",
                    "description": "Test",
                    "interface": "lan",
                    "enabled": "1",
                }
            }
        }
    }

    ents = await _compile_firewall_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 1
    assert ents[0].entity_description.name == "Firewall: lan: Test"


@pytest.mark.asyncio
async def test_firewall_rule_skips_non_string_interface(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Rules with non-string interface values should be skipped.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "rules": {
                "r1": {
                    "uuid": "r1",
                    "description": "Test",
                    "%interface": ["not", "a", "string"],
                    "enabled": "1",
                }
            }
        }
    }

    ents = await _compile_firewall_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    (
        "compile_func",
        "nat_family",
        "rule_id",
        "description",
        "expected_key",
    ),
    [
        pytest.param(
            _compile_nat_source_rules_switches,
            "source_nat",
            "nat1",
            "Source NAT Rule",
            "firewall.nat.source_nat.nat1",
            id="source",
        ),
        pytest.param(
            _compile_nat_destination_rules_switches,
            "d_nat",
            "dnat1",
            "Destination NAT Rule",
            "firewall.nat.d_nat.dnat1",
            id="destination",
        ),
        pytest.param(
            _compile_nat_one_to_one_rules_switches,
            "one_to_one",
            "oto1",
            "One-to-One NAT Rule",
            "firewall.nat.one_to_one.oto1",
            id="one-to-one",
        ),
        pytest.param(
            _compile_nat_npt_rules_switches,
            "npt",
            "npt1",
            "NPT NAT Rule",
            "firewall.nat.npt.npt1",
            id="npt",
        ),
    ],
)
async def test_compile_nat_rule_switches(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
    compile_func: Callable[..., Any],
    nat_family: str,
    rule_id: str,
    description: str,
    expected_key: str,
) -> None:
    """Test compilation of NAT rule switches across all supported families.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        compile_func (Callable[..., Any]): Entity compiler invoked to build the switch collection.
        nat_family (str): NAT rule family used to select inbound or outbound compilation.
        rule_id (str): Firewall or NAT rule identifier targeted by the switch.
        description (str): Scenario label used to identify the parameterized case.
        expected_key (str): Expected description key selected by entity compilation.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "nat": {
                nat_family: {
                    rule_id: {
                        "uuid": rule_id,
                        "description": description,
                        "%interface": "wan",
                        "enabled": "1",
                    }
                }
            }
        }
    }
    ents = await compile_func(config_entry, coordinator, state)
    assert len(ents) == 1
    assert isinstance(ents[0], OPNsenseNATRuleSwitch)
    assert ents[0].entity_description.key == expected_key


@pytest.mark.asyncio
@pytest.mark.parametrize(
    (
        "compile_func",
        "nat_family",
        "expected_key",
    ),
    [
        pytest.param(
            _compile_nat_source_rules_switches,
            "source_nat",
            "firewall.nat.source_nat.valid",
            id="source",
        ),
        pytest.param(
            _compile_nat_destination_rules_switches,
            "d_nat",
            "firewall.nat.d_nat.valid",
            id="destination",
        ),
        pytest.param(
            _compile_nat_one_to_one_rules_switches,
            "one_to_one",
            "firewall.nat.one_to_one.valid",
            id="one-to-one",
        ),
        pytest.param(
            _compile_nat_npt_rules_switches,
            "npt",
            "firewall.nat.npt.valid",
            id="npt",
        ),
    ],
)
@pytest.mark.parametrize(
    (
        "invalid_interface_key",
        "invalid_interface_value",
    ),
    [
        pytest.param(None, None, id="missing"),
        pytest.param("%interface", "", id="percent-empty"),
        pytest.param("%interface", "   ", id="percent-whitespace"),
        pytest.param("%interface", {"name": "lan"}, id="percent-non-string"),
        pytest.param("interface", {"name": "lan"}, id="interface-non-string"),
    ],
)
async def test_compile_nat_rule_switches_skips_invalid_interface(
    coordinator: MagicMock,
    make_config_entry: Callable[..., MockConfigEntry],
    compile_func: Callable[..., Any],
    nat_family: str,
    expected_key: str,
    invalid_interface_key: str | None,
    invalid_interface_value: Any,
) -> None:
    """NAT rule compilation should skip malformed interface values.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        compile_func (Callable[..., Any]): Entity compiler invoked to build the switch collection.
        nat_family (str): NAT rule family used to select inbound or outbound compilation.
        expected_key (str): Expected description key selected by entity compilation.
        invalid_interface_key (str | None): Interface field containing the malformed value, when applicable.
        invalid_interface_value (Any): Malformed interface payload used to test validation.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    invalid_rule: dict[str, Any] = {
        "description": "Invalid Interface",
        "enabled": "1",
    }
    if invalid_interface_key is not None:
        invalid_rule[invalid_interface_key] = invalid_interface_value
    state = {
        "firewall": {
            "nat": {
                nat_family: {
                    "invalid": {
                        **invalid_rule,
                    },
                    "valid": {
                        "description": "String Interface",
                        "interface": "wan",
                        "enabled": "1",
                    },
                }
            }
        }
    }
    ents = await compile_func(config_entry, coordinator, state)
    assert len(ents) == 1
    assert isinstance(ents[0], OPNsenseNATRuleSwitch)
    assert ents[0].entity_description.key == expected_key


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("compile_func", "nat_family", "name_prefix"),
    [
        pytest.param(_compile_nat_source_rules_switches, "source_nat", "NAT Source", id="source"),
        pytest.param(
            _compile_nat_destination_rules_switches, "d_nat", "NAT Destination", id="destination"
        ),
        pytest.param(
            _compile_nat_one_to_one_rules_switches, "one_to_one", "NAT One to One", id="one-to-one"
        ),
        pytest.param(_compile_nat_npt_rules_switches, "npt", "NAT NPTv6", id="npt"),
    ],
)
@pytest.mark.parametrize(
    ("interface_fields", "expected_interface"),
    [
        pytest.param({"interface": "opt1", "%interface": "DMZ"}, "DMZ", id="both"),
        pytest.param({"interface": "lan"}, "lan", id="percent-missing"),
        pytest.param({"interface": "lan", "%interface": ""}, "lan", id="percent-empty"),
        pytest.param({"interface": "lan", "%interface": "   "}, "lan", id="percent-whitespace"),
        pytest.param({"interface": ""}, "any", id="any-interface"),
    ],
)
async def test_nat_rule_switch_interface(
    make_config_entry: Callable[..., MockConfigEntry],
    compile_func: Callable[..., Any],
    nat_family: str,
    name_prefix: str,
    interface_fields: dict[str, str],
    expected_interface: str,
) -> None:
    """Name and interface attribute should prefer ``%interface`` over ``interface``.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
        compile_func (Callable[..., Any]): Entity compiler invoked to build the switch collection.
        nat_family (str): NAT section name holding the rule.
        name_prefix (str): Expected entity name prefix for the NAT family.
        interface_fields (dict[str, str]): Interface portion of the rule payload.
        expected_interface (str): Interface expected in the entity name and attribute.
    """
    rule = {"description": "Test", "enabled": "1", **interface_fields}
    state = {"firewall": {"nat": {nat_family: {"rule1": rule}}}}
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})

    ents = await compile_func(config_entry, make_coord(state), state)

    assert len(ents) == 1
    ent = ents[0]
    stub_async_write_ha_state(ent)
    ent._handle_coordinator_update()
    assert ent.entity_description.name == f"{name_prefix}: {expected_interface}: Test"
    assert ent.extra_state_attributes["interface"] == expected_interface


@pytest.mark.asyncio
async def test_compile_nat_rule_switches_uses_rule_key_for_missing_uuid(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Use the NAT payload mapping key when uuid is missing.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "nat": {
                "source_nat": {
                    "fallback-key": {
                        "description": "Source NAT Rule",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                }
            }
        }
    }
    ents = await _compile_nat_source_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 1
    assert isinstance(ents[0], OPNsenseNATRuleSwitch)
    assert ents[0].entity_description.key == "firewall.nat.source_nat.fallback-key"


@pytest.mark.asyncio
async def test_nat_rule_switch_with_dotted_rule_key_uses_full_rule_id(
    coordinator: MagicMock,
    ph_hass: HomeAssistant,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Preserve dots in NAT rule IDs derived from payload keys.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (HomeAssistant): Home Assistant test instance used to register and inspect entities.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    state = {
        "firewall": {
            "nat": {
                "source_nat": {
                    "fallback.key.with.dots": {
                        "description": "Source NAT Rule",
                        "%interface": "wan",
                        "enabled": "1",
                    }
                }
            }
        }
    }
    ents = await _compile_nat_source_rules_switches(config_entry, coordinator, state)
    assert len(ents) == 1
    ent = ents[0]
    assert isinstance(ent, OPNsenseNATRuleSwitch)
    assert ent.entity_description.key == "firewall.nat.source_nat.fallback.key.with.dots"

    ent.coordinator = make_coord(state)
    ent.hass = ph_hass
    ent.entity_id = "switch.source_nat_fallback_rule_key_with_dots"
    stub_async_write_ha_state(ent)

    ent._client = MagicMock()
    ent._client.toggle_nat_rule = AsyncMock(return_value=True)
    await ent.async_turn_on()
    ent._client.toggle_nat_rule.assert_awaited_once_with(
        "source_nat",
        "fallback.key.with.dots",
        "on",
    )


@pytest.mark.asyncio
async def test_compile_new_api_empty_state(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Test compilation functions handle empty/missing state gracefully.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})

    # Test empty state
    ents = await _compile_firewall_rules_switches(config_entry, coordinator, {})
    assert ents == []

    ents = await _compile_nat_source_rules_switches(config_entry, coordinator, {})
    assert ents == []

    # Test state with firewall but no rules
    state: dict[str, Any] = {"firewall": {}}
    ents = await _compile_firewall_rules_switches(config_entry, coordinator, state)
    assert ents == []

    ents = await _compile_nat_source_rules_switches(config_entry, coordinator, state)
    assert ents == []


@pytest.mark.asyncio
async def test_async_setup_entry_records_none_for_malformed_service_identity_row(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Service identity must be stable even if some rows are malformed.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture used to isolate integration boundaries.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    coordinator = make_coord(
        {
            "services": [
                {"id": "locked", "name": "Locked", "locked": 1},
                {},
                {"id": "svc", "name": "svc", "locked": 0, "status": True},
            ]
        }
    )
    config_entry = make_config_entry(
        {
            CONF_DEVICE_UNIQUE_ID: "id",
            CONF_SYNC_FIREWALL_AND_NAT: False,
            CONF_SYNC_SERVICES: True,
            CONF_SYNC_VPN: False,
            CONF_SYNC_CARP: False,
            CONF_SYNC_UNBOUND: False,
        }
    )
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)

    recorded: dict[str, Any] = {}
    created: list[Any] = []

    def capture(
        _entry: MockConfigEntry,
        _platform: str,
        entities: Any | None = None,
        *,
        preserve_prefix: tuple[str, ...] | None = None,
    ) -> None:
        """Capture desired entities input for reconciliation.

        Args:
            _entry (MockConfigEntry): Config entry passed through the mocked platform loader.
            _platform (str): Platform name passed through the mocked loader.
            entities (Any | None): Entities captured by the platform add callback.
            preserve_prefix (tuple[str, ...] | None): Prefixes of retained registry entries.
        """
        recorded["entities"] = entities

    def add_entities(ents: Iterable[Any], _update_before_add: bool = False) -> None:
        """Capture compiled switch entities.

        Args:
            ents (Iterable[Any]): Entities captured by the platform add callback.
            _update_before_add (bool): Whether Home Assistant requested an update before adding the entities.
        """
        created.extend(ents)

    monkeypatch.setattr(switch_mod, "record_desired_entities", capture)

    await switch_mod.async_setup_entry(
        MagicMock(), config_entry, cast("AddEntitiesCallback", add_entities)
    )
    assert recorded["entities"] is None
    assert [entity.entity_description.key for entity in created] == ["service.svc.status"]


def test_service_switch_get_service_matches_normalized_identity(
    coordinator: MagicMock, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Service switch should remain available when service ids need normalization.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = {
        "services": [
            {"id": "  svc1  ", "name": "svc1", "status": True},
        ]
    }
    ent = OPNsenseServiceSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key="service.svc1.status", name="Svc 1"),
    )
    ent.entity_id = "switch.svc1"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._handle_coordinator_update()

    assert ent.available is True
    assert ent.is_on is True


@pytest.mark.parametrize(
    ("service", "identity"),
    [
        ({"id": "  svc-padded  ", "name": "svc-padded", "status": False}, "svc-padded"),
        ({"name": "svc-name-only", "status": False}, "svc-name-only"),
    ],
)
@pytest.mark.asyncio
async def test_service_switch_controls_normalized_identity(
    coordinator: MagicMock,
    ph_hass: Any,
    service: Mapping[str, Any],
    identity: str,
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Service switch should control services when identity is trimmed id or fallback name.

    Args:
        coordinator (MagicMock): Mock coordinator supplying entity data and client behavior.
        ph_hass (Any): Home Assistant test instance used to register and inspect entities.
        service (Mapping[str, Any]): Service payload used to construct and update the switch.
        identity (str): Stable identity fragment expected in the entity unique ID.
        make_config_entry (Callable[..., MockConfigEntry]): Factory for the fake integration config entry.
    """
    config_entry = make_config_entry({CONF_DEVICE_UNIQUE_ID: "dev1"})
    setattr(config_entry.runtime_data, COORDINATOR, coordinator)
    coordinator.data = {"services": [service]}
    ent = OPNsenseServiceSwitch(
        config_entry=config_entry,
        coordinator=coordinator,
        entity_description=SwitchEntityDescription(key=f"service.{identity}.status", name="Svc"),
    )
    ent.hass = ph_hass
    ent.coordinator = make_coord({"services": [service]})
    ent.entity_id = f"switch.service.{identity}"
    object.__setattr__(ent, "async_write_ha_state", lambda: None)

    ent._client = MagicMock()
    ent._client.start_service = AsyncMock(return_value=True)
    ent._client.stop_service = AsyncMock(return_value=True)

    ent._handle_coordinator_update()
    assert ent.available is True

    await ent.async_turn_on()
    ent._client.start_service.assert_awaited_once_with(identity)

    await ent.async_turn_off()
    ent._client.stop_service.assert_awaited_once_with(identity)
