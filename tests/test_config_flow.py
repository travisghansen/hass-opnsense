"""Unit tests for the config flow and options flow of the hass-opnsense integration.

Tests include URL parsing/validation, exception mapping for user input,
and options flow behaviors such as device tracker handling.
"""

from collections.abc import Callable
import ipaddress
from typing import Any, Never
from unittest.mock import AsyncMock, MagicMock

from aiopnsense import OPNsenseClient, exceptions as aiopnsense_exceptions
from aiopnsense.exceptions import (
    OPNsenseError,
    OPNsenseInvalidURL,
    OPNsenseMissingDeviceUniqueID,
    OPNsenseSSLError,
)
from homeassistant.config_entries import SOURCE_USER
from homeassistant.const import (
    CONF_NAME,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import AbortFlow, FlowResultType
import pytest
import voluptuous as vol

import custom_components.opnsense.config_flow as cf_mod
from custom_components.opnsense.config_flow import (
    CONF_DEVICE_TRACKING_MODE,
    DEVICE_TRACKING_MODE_ALL,
    DEVICE_TRACKING_MODE_DISABLED,
    DEVICE_TRACKING_MODE_SELECTED,
    OPTIONS_INIT_NUMBER_BOUNDS,
)
from custom_components.opnsense.const import (
    CONF_DEVICE_TRACKER_CONSIDER_HOME,
    CONF_DEVICE_TRACKER_ENABLED,
    CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
    CONF_DEVICE_TRACKER_SCAN_INTERVAL,
    CONF_DEVICE_UNIQUE_ID,
    CONF_DEVICES,
    CONF_ENTRY_TYPE,
    CONF_FIRMWARE_VERSION,
    CONF_GRANULAR_SYNC_OPTIONS,
    CONF_MANUAL_DEVICES,
    CONF_SYNC_FIREWALL_AND_NAT,
    CONF_SYNC_LIVE_TRAFFIC,
    CONF_SYNC_SMART,
    CONF_SYNC_TELEMETRY,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    ENTRY_TYPE_CARP,
    ENTRY_TYPE_DEVICE,
    GRANULAR_SYNC_ITEMS,
)
from tests.common import MockConfigEntry
from tests.utilities import arp_ndp_entry, arp_ndp_table, patch_opnsense_client

requires_conditional_fields = pytest.mark.skipif(
    not cf_mod.SUPPORTS_CONDITIONAL_FIELDS,
    reason="Home Assistant before 2026.11 cannot show form fields conditionally",
)


def _make_options_flow(config_entry: Any) -> Any:
    """Create an options flow using Home Assistant's built-in config entry lookup.

    Returns:
        Any: Configured object produced by the local test double.

    Args:
        config_entry (Any): Configuration entry exercised by the scenario.
    """
    if not isinstance(getattr(config_entry, "entry_id", None), str):
        config_entry.entry_id = "test-entry"
    flow = cf_mod.OPNsenseOptionsFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_update_entry = MagicMock()
    flow.hass.config_entries.async_get_known_entry = MagicMock(return_value=config_entry)
    flow.handler = config_entry.entry_id
    return flow


def _make_device_tracker_options_flow(config_entry: Any) -> Any:
    """Create an options flow ready to render the device-tracker picker.

    Args:
        config_entry (Any): Configuration entry exercised by the scenario.

    Returns:
        Any: Options flow with its stored config and options initialized.
    """
    flow = _make_options_flow(config_entry)
    flow._config = dict(config_entry.data)
    flow._options = dict(config_entry.options)
    return flow


def _device_tracker_selector_options(result: dict[str, Any]) -> dict[str, str]:
    """Return the rendered device-tracker selector choices.

    Args:
        result (dict[str, Any]): Form result returned by the options flow.

    Returns:
        dict[str, str]: Selector values mapped to their user-facing labels.
    """
    schema: vol.Schema = result["data_schema"]
    device_selector = next(
        control
        for marker, control in schema.schema.items()
        if getattr(marker, "schema", None) == CONF_DEVICES
    )
    return {option["value"]: option["label"] for option in device_selector.config["options"]}


class _CarpFlowClient:
    """Fake client for CARP config-flow validation and setup tests."""

    def __init__(
        self,
        *,
        firmware_version: str = "26.1.11",
        system_name: str = "fw-a.example",
        carp_interfaces: list[dict[str, str]] | None = None,
        validate_error: BaseException | None = None,
    ) -> None:
        """Initialize fake client responses for config-flow tests.

        Args:
            firmware_version (str): Firmware version returned by the fake client.
            system_name (str): System name returned by the fake client.
            carp_interfaces (list[dict[str, str]] | None): CARP interface rows returned by the fake
                client.
            validate_error (BaseException | None): Optional validation exception raised by the fake
                client.
        """
        self.firmware_version = firmware_version
        self.system_name = system_name
        self.carp_interfaces = (
            carp_interfaces
            if carp_interfaces is not None
            else [
                {
                    "interface": "lan",
                    "subnet": "192.0.2.1",
                    "vhid": "1",
                    "status": "MASTER",
                }
            ]
        )
        self.validate = AsyncMock()
        if validate_error is not None:
            self.validate.side_effect = validate_error
        self.async_close = AsyncMock()
        self.get_device_unique_id = AsyncMock(return_value="dev-id")

    async def get_host_firmware_version(self) -> str:
        """Return fake firmware version.

        Returns:
            str: Synthetic identifier, URL, or text exposed by the test double.
        """
        return self.firmware_version

    async def get_system_info(self) -> dict[str, str]:
        """Return fake responder metadata.

        Returns:
            dict[str, str]: Synthetic string-valued API record.
        """
        return {"name": self.system_name}

    async def get_carp(self) -> dict[str, Any]:
        """Return CARP endpoint payload.

        Returns:
            dict[str, Any]: Synthetic integration or API data mapping.
        """
        return {"interfaces": self.carp_interfaces}


def _make_basic_device_input() -> dict[str, Any]:
    """Build a minimal device-flow input payload.

    Returns:
        dict[str, Any]: Synthetic integration or API data mapping.
    """
    return {
        "url": "https://router.example",
        "username": "user",
        "password": "pass",
        "verify_ssl": True,
        "granular_sync_options": False,
    }


def _make_basic_carp_input() -> dict[str, Any]:
    """Build a minimal CARP-flow input payload.

    Returns:
        dict[str, Any]: Synthetic integration or API data mapping.
    """
    return {
        "url": "https://router.example",
        "username": "user",
        "password": "pass",
        "verify_ssl": True,
    }


def test_mac_and_ip_and_cleanse() -> None:
    """Validate MAC/IP helpers and cleanse sensitive data."""
    assert cf_mod.normalize_mac_address("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"
    assert cf_mod.normalize_mac_address("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert cf_mod.normalize_mac_address("not-a-mac") is None

    # IP validation
    assert cf_mod.is_ip_address("192.168.1.1")
    assert not cf_mod.is_ip_address("not-an-ip")

    # cleanse sensitive data
    msg = "user=admin&pass=secret"
    out = cf_mod.cleanse_sensitive_data(msg, ["secret"])
    assert "[redacted]" in out
    assert "secret" not in out


def test_device_tracking_mode_helper() -> None:
    """Map stored devices to the expected UI tracking mode."""
    assert (
        cf_mod._get_device_tracking_mode(False, ["aa:bb:cc:dd:ee:ff"])
        == DEVICE_TRACKING_MODE_DISABLED
    )
    assert cf_mod._get_device_tracking_mode(True, []) == DEVICE_TRACKING_MODE_ALL
    assert cf_mod._get_device_tracking_mode(True, None) == DEVICE_TRACKING_MODE_ALL
    assert cf_mod._get_device_tracking_mode(True, ["aa:bb:cc:dd:ee:ff"]) == (
        DEVICE_TRACKING_MODE_SELECTED
    )


def test_parse_and_merge_manual_devices() -> None:
    """Parse mixed separators and deduplicate MAC addresses in order."""
    parsed = cf_mod._parse_manual_devices(
        "AA-BB-CC-DD-EE-FF,\n11:22:33:44:55:66\ninvalid\naa:bb:cc:dd:ee:ff"
    )
    assert parsed == [
        "aa:bb:cc:dd:ee:ff",
        "11:22:33:44:55:66",
        "aa:bb:cc:dd:ee:ff",
    ]
    assert cf_mod._merge_selected_devices(
        ["11:22:33:44:55:66", "aa-bb-cc-dd-ee-ff"],
        parsed,
    ) == [
        "11:22:33:44:55:66",
        "aa:bb:cc:dd:ee:ff",
    ]


def test_device_entry_sort_key_numeric_ip_sorting() -> None:
    """Sort key should use numeric IP ordering when an IP is available."""
    ip_by_mac = {
        "aa:bb:cc:dd:ee:ff": "10.0.0.5",
        "11:22:33:44:55:66": "",
        "22:33:44:55:66:77": "192.168.1.2",
        "33:44:55:66:77:88": "192.168.1.10",
    }
    ip_key = cf_mod._device_entry_sort_key(
        "aa:bb:cc:dd:ee:ff",
        "host-a [10.0.0.5 | aa:bb:cc:dd:ee:ff]",
        ip_by_mac,
    )
    label_key = cf_mod._device_entry_sort_key(
        "11:22:33:44:55:66",
        "host-b [11:22:33:44:55:66]",
        ip_by_mac,
    )
    subnet_key_2 = cf_mod._device_entry_sort_key(
        "22:33:44:55:66:77",
        "host-c [192.168.1.2 | 22:33:44:55:66:77]",
        ip_by_mac,
    )
    subnet_key_10 = cf_mod._device_entry_sort_key(
        "33:44:55:66:77:88",
        "host-d [192.168.1.10 | 33:44:55:66:77:88]",
        ip_by_mac,
    )
    assert ip_key == (1, (4, int(ipaddress.ip_address("10.0.0.5"))))
    assert label_key == (2, "host-b [11:22:33:44:55:66]")
    assert subnet_key_2 < subnet_key_10


def test_clean_and_parse_url_success_and_failure() -> None:
    """Clean and parse URL, fix missing scheme and handle invalid URL."""
    ui = {CONF_URL: "router.example"}
    cf_mod._clean_and_parse_url(ui)
    assert ui[CONF_URL] == "https://router.example"

    auth_ui = {CONF_URL: "https://user:pass@router.example:8443"}
    cf_mod._clean_and_parse_url(auth_ui)
    assert auth_ui[CONF_URL] == "https://router.example:8443"

    ipv6_ui = {CONF_URL: "https://user:pass@[2001:db8::1]:8443"}
    cf_mod._clean_and_parse_url(ipv6_ui)
    assert ipv6_ui[CONF_URL] == "https://[2001:db8::1]:8443"

    invalid_port_ui = {CONF_URL: "https://router.example:abc"}
    with pytest.raises(OPNsenseInvalidURL):
        cf_mod._clean_and_parse_url(invalid_port_ui)

    # invalid netloc -> raise OPNsenseInvalidURL
    with pytest.raises(OPNsenseInvalidURL):
        cf_mod._clean_and_parse_url({CONF_URL: ""})

    missing_host_ui = {CONF_URL: "https://:8443"}
    with pytest.raises(OPNsenseInvalidURL):
        cf_mod._clean_and_parse_url(missing_host_ui)


@pytest.mark.parametrize(
    ("input_url", "expected_url"),
    [
        pytest.param(
            "router.example:8443", "https://router.example:8443", id="no-scheme-custom-port"
        ),
        pytest.param("router.example:443", "https://router.example", id="no-scheme-default-port"),
        pytest.param(
            "https://router.example:443", "https://router.example", id="https-default-port"
        ),
        pytest.param("http://router.example:80", "http://router.example", id="http-default-port"),
        pytest.param(
            "https://router.example:8443",
            "https://router.example:8443",
            id="https-custom-port",
        ),
        pytest.param(
            "http://router.example:8080", "http://router.example:8080", id="http-custom-port"
        ),
    ],
)
def test_clean_and_parse_url_normalizes_scheme_and_ports(input_url: str, expected_url: str) -> None:
    """Normalize URL schemes and ports into their canonical form.

    Args:
        input_url (str): User-entered OPNsense URL.
        expected_url (str): Canonical URL expected after normalization.
    """
    user_input = {CONF_URL: input_url}

    cf_mod._clean_and_parse_url(user_input)

    assert user_input[CONF_URL] == expected_url


@pytest.mark.parametrize(
    ("stored_url", "normalized_url"),
    [
        ("https://router.example:443", "https://router.example"),
        ("http://router.example:80", "http://router.example"),
    ],
)
def test_url_conflict_matches_persisted_default_ports(
    make_config_entry: Callable[..., MockConfigEntry], stored_url: str, normalized_url: str
) -> None:
    """Opposite-kind URL conflicts should match legacy explicit default ports.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        stored_url (str): URL currently stored on the configuration entry.
        normalized_url (str): Canonical URL expected in stored configuration.
    """
    existing_entry = make_config_entry(
        data={
            CONF_URL: stored_url,
            CONF_USERNAME: "carp-user",
            CONF_PASSWORD: "carp-pass",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])

    result = flow._async_abort_if_url_conflict(url=normalized_url, carp=False)

    assert result is not None
    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"


def test_url_conflict_skips_invalid_stored_urls_and_continues_scanning() -> None:
    """Ignore unusable stored URLs and continue until a normalized match is found."""
    entries = [
        MagicMock(entry_id="non-string", data={CONF_URL: 123}),
        MagicMock(entry_id="malformed", data={CONF_URL: "https://"}),
        MagicMock(entry_id="mismatch", data={CONF_URL: "other.example"}),
        MagicMock(
            entry_id="match",
            data={CONF_URL: "https://router.example", CONF_ENTRY_TYPE: ENTRY_TYPE_CARP},
        ),
    ]
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries.async_entries.return_value = entries

    result = flow._async_abort_if_url_conflict(url="https://router.example", carp=False)

    assert result is not None
    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exception_factory", "expected"),
    [
        (aiopnsense_exceptions.OPNsenseBelowMinFirmware, "below_min_firmware"),
        (aiopnsense_exceptions.OPNsenseUnknownFirmware, "unknown_firmware"),
        (aiopnsense_exceptions.OPNsenseMissingDeviceUniqueID, "missing_device_unique_id"),
        (aiopnsense_exceptions.OPNsenseInvalidURL, "invalid_url_format"),
        (aiopnsense_exceptions.OPNsenseSSLError, "cannot_connect_ssl"),
        (aiopnsense_exceptions.OPNsenseInvalidAuth, "invalid_auth"),
        (aiopnsense_exceptions.OPNsensePrivilegeMissing, "privilege_missing"),
        (aiopnsense_exceptions.OPNsenseTimeoutError, "connect_timeout"),
        (aiopnsense_exceptions.OPNsenseConnectionError, "cannot_connect"),
    ],
)
async def test_validate_input_exception_mapping(
    monkeypatch: pytest.MonkeyPatch,
    exception_factory: type[aiopnsense_exceptions.OPNsenseError],
    expected: str,
) -> None:
    """Ensure validate_input maps public aiopnsense exceptions to form errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        exception_factory (type[aiopnsense_exceptions.OPNsenseError]): OPNsense exception class
            exercised by the parameterized form-error mapping case.
        expected (str): Outcome asserted by the parameterized scenario.
    """
    exc = exception_factory("boom")

    async def _raiser(*args: object, **kwargs: object) -> Never:
        """Raise the prepared exception so input error mapping can be validated.

        Args:
            args (object): Additional positional arguments accepted by the test double.
            kwargs (object): Additional keyword arguments accepted by the test double.

        Returns:
            Never: This test double always raises and never returns.

        Raises:
            exc: Always raised with the prepared exception for the current parametrized case.
        """
        raise exc

    monkeypatch.setattr(cf_mod, "_validate_client_details", _raiser)
    errors: dict[str, str] = {}
    res = await cf_mod.validate_input(hass=MagicMock(), user_input={}, errors=errors)
    assert res.get("base") == expected


@pytest.mark.asyncio
async def test_validate_input_reraises_unmapped_opnsense_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_input should re-raise OPNsense errors without form mappings.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    exc = OPNsenseError("unmapped")

    async def _raiser(*args: object, **kwargs: object) -> Never:
        """Raise an unmapped OPNsense error.

        Args:
            args (object): Additional positional arguments accepted by the test double.
            kwargs (object): Additional keyword arguments accepted by the test double.

        Returns:
            Never: This test double always raises and never returns.

        Raises:
            exc: Always raised to exercise the re-raise path.
        """
        raise exc

    monkeypatch.setattr(cf_mod, "_validate_client_details", _raiser)

    with pytest.raises(OPNsenseError) as err:
        await cf_mod.validate_input(hass=MagicMock(), user_input={}, errors={})

    assert err.value is exc


@pytest.mark.asyncio
async def test_validate_input_timeout_uses_connect_timeout_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OPNsense timeout should map to connect_timeout and redact credentials in logs.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    username = "admin"
    password = "supersecret"
    log_error = MagicMock()

    async def _raiser(*args: object, **kwargs: object) -> Never:
        """Raise an OPNsense timeout that includes secrets in the message.

        Args:
            args (object): Additional positional arguments accepted by the test double.
            kwargs (object): Additional keyword arguments accepted by the test double.

        Returns:
            Never: This test double always raises and never returns.

        Raises:
            aiopnsense_exceptions.OPNsenseTimeoutError: Always raised with a message containing
                test credentials.
        """
        raise aiopnsense_exceptions.OPNsenseTimeoutError(
            f"timed out for user={username} pass={password}"
        )

    monkeypatch.setattr(cf_mod, "_validate_client_details", _raiser)
    monkeypatch.setattr(cf_mod._LOGGER, "error", log_error)
    result = await cf_mod.validate_input(
        hass=MagicMock(),
        user_input={CONF_USERNAME: username, CONF_PASSWORD: password},
        errors={},
    )

    assert result.get("base") == "connect_timeout"
    log_error.assert_called_once()
    log_message = log_error.call_args.args[0]
    assert isinstance(log_message, str)
    assert "[redacted]" in log_message
    assert username not in log_message
    assert password not in log_message


@pytest.mark.asyncio
async def test_async_step_user_shows_menu() -> None:
    """Initial config flow step should provide standalone labels and placeholders."""
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_user()

    assert result["type"] == "menu"
    assert result["step_id"] == "user"
    assert result["menu_options"] == {
        "device": "Firewall entry",
        "carp": "CARP VIP entry",
    }
    assert result["description_placeholders"] == {
        "doc_url": "https://github.com/travisghansen/hass-opnsense"
    }


@pytest.mark.asyncio
async def test_async_step_device_creates_entry_and_sets_entry_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Device flow should continue to set a hardware-backed entry type.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    object.__setattr__(
        flow,
        "async_set_unique_id",
        AsyncMock(),
    )
    object.__setattr__(flow, "_abort_if_unique_id_configured", lambda: None)
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[])

    result = await flow.async_step_device(user_input=_make_basic_device_input())

    assert result["type"] == "create_entry"
    assert result["data"][CONF_ENTRY_TYPE] == ENTRY_TYPE_DEVICE
    assert result["data"][CONF_DEVICE_UNIQUE_ID] == "dev-id"
    assert not result["data"][CONF_GRANULAR_SYNC_OPTIONS]


@pytest.mark.asyncio
async def test_async_step_device_routes_to_granular_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without conditional fields, Granular Sync must continue to its own step.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    object.__setattr__(
        flow,
        "async_set_unique_id",
        AsyncMock(),
    )
    object.__setattr__(flow, "_abort_if_unique_id_configured", lambda: None)
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[])

    monkeypatch.setattr(cf_mod, "SUPPORTS_CONDITIONAL_FIELDS", False)
    ui = _make_basic_device_input()
    ui[CONF_GRANULAR_SYNC_OPTIONS] = True
    result = await flow.async_step_device(user_input=ui)

    assert result["type"] == "form"
    assert result["step_id"] == "granular_sync"


@pytest.mark.asyncio
async def test_async_step_device_aborts_on_duplicate_carp_url(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Device flow should reject a normalized URL already used by a CARP entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    existing_entry = make_config_entry(
        data={
            CONF_URL: "https://router.example",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_USERNAME: "carp-user",
            CONF_PASSWORD: "carp-pass",
        },
        options={},
    )
    assert existing_entry.data[CONF_ENTRY_TYPE] == ENTRY_TYPE_CARP

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    set_unique_id = AsyncMock()
    abort_if_configured = MagicMock()
    object.__setattr__(flow, "async_set_unique_id", set_unique_id)
    object.__setattr__(flow, "_abort_if_unique_id_configured", abort_if_configured)

    user_input = _make_basic_device_input()
    user_input[CONF_URL] = "https://router.example/"
    result = await flow.async_step_device(user_input=user_input)

    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"
    flow.hass.config_entries.async_entries.assert_called_once_with(DOMAIN)
    set_unique_id.assert_not_awaited()
    abort_if_configured.assert_not_called()


@pytest.mark.asyncio
async def test_async_step_carp_aborts_on_device_url_conflict(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP flow should reject a URL already used by a device entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    existing_entry = make_config_entry(
        data={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "device-user",
            CONF_PASSWORD: "device-pass",
        },
        options={},
    )

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    abort_match = MagicMock(return_value={"type": "abort", "reason": "already_configured"})
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)

    user_input = _make_basic_carp_input()
    user_input[CONF_URL] = "https://router.example/"
    result = await flow.async_step_carp(user_input=user_input)

    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"
    flow.hass.config_entries.async_entries.assert_called_once_with(DOMAIN)
    abort_match.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored_url", "normalized_url"),
    [
        ("https://router.example:443", "https://router.example"),
        ("http://router.example:80", "http://router.example"),
    ],
)
async def test_async_step_carp_aborts_on_legacy_default_port_duplicate(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    stored_url: str,
    normalized_url: str,
) -> None:
    """CARP setup should reject canonical duplicates stored with default ports.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        stored_url (str): URL currently stored on the configuration entry.
        normalized_url (str): Canonical URL expected in stored configuration.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    existing_entry = make_config_entry(
        data={
            CONF_URL: stored_url,
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_USERNAME: "carp-user",
            CONF_PASSWORD: "carp-pass",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    abort_match = MagicMock()
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    user_input = _make_basic_carp_input()
    user_input[CONF_URL] = normalized_url

    result = await flow.async_step_carp(user_input=user_input)

    assert result["type"] == "abort"
    assert result["reason"] == "already_configured"
    abort_match.assert_not_called()


@pytest.mark.asyncio
async def test_async_step_device_allows_same_url_for_non_carp_entry(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Device flow should not block URL duplicates when matching entry is not CARP.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    existing_entry = make_config_entry(
        data={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "device-user",
            CONF_PASSWORD: "device-pass",
        },
        options={},
    )
    assert existing_entry.data.get(CONF_ENTRY_TYPE, ENTRY_TYPE_DEVICE) == ENTRY_TYPE_DEVICE

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    set_unique_id = AsyncMock()
    abort_if_configured = MagicMock()

    object.__setattr__(
        flow,
        "async_set_unique_id",
        set_unique_id,
    )
    object.__setattr__(flow, "_abort_if_unique_id_configured", abort_if_configured)

    user_input = _make_basic_device_input()
    user_input[CONF_URL] = "https://router.example/"
    result = await flow.async_step_device(user_input=user_input)

    assert result["type"] == "create_entry"
    assert result["data"][CONF_ENTRY_TYPE] == ENTRY_TYPE_DEVICE
    assert result["data"][CONF_URL] == "https://router.example"
    set_unique_id.assert_awaited_once_with("dev-id")
    abort_if_configured.assert_called_once_with()


@pytest.mark.asyncio
async def test_async_step_carp_validates_without_device_id_and_sets_entry_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CARP flow should validate with device-id disabled and skip granular sync fields.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_carp(user_input=_make_basic_carp_input())

    assert result["type"] == "create_entry"
    assert result["data"][CONF_ENTRY_TYPE] == ENTRY_TYPE_CARP
    assert result["data"][CONF_FIRMWARE_VERSION] == client.firmware_version
    assert result["data"][CONF_NAME] == f"{client.system_name} CARP VIP"
    assert result["data"].get(CONF_DEVICE_UNIQUE_ID) is None
    assert result["data"].get(CONF_GRANULAR_SYNC_OPTIONS) is None
    client.validate.assert_awaited_once_with(require_device_id=False)
    client.get_device_unique_id.assert_not_awaited()


@pytest.mark.asyncio
async def test_async_step_carp_without_input_shows_empty_form() -> None:
    """Opening CARP setup without input should show the initial empty form."""
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_carp(None)

    assert result["type"] == "form"
    assert result["step_id"] == "carp"
    assert result["errors"] == {}
    assert result["description_placeholders"] is not None
    assert result["description_placeholders"]["firmware"] == "Unknown"


@pytest.mark.asyncio
async def test_async_step_import_delegates_to_device_step() -> None:
    """YAML import should delegate its payload unchanged to the device step."""
    flow = cf_mod.OPNsenseConfigFlow()
    user_input = _make_basic_device_input()
    expected: dict[str, Any] = {"type": "abort", "reason": "test"}
    device_step = AsyncMock(return_value=expected)
    object.__setattr__(flow, "async_step_device", device_step)

    result = await flow.async_step_import(user_input)

    assert result == expected
    device_step.assert_awaited_once_with(user_input)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "interfaces",
    [
        None,
        (),
        "not-a-list",
        [],
        [{}],
        ["not-a-mapping"],
        [{"vhid": "", "subnet": "192.0.2.1"}],
        [{"vhid": "1", "subnet": ""}],
        [{"vhid": "  ", "subnet": "  "}],
    ],
)
async def test_async_step_carp_rejects_malformed_or_blank_vip_rows(
    monkeypatch: pytest.MonkeyPatch,
    interfaces: Any,
) -> None:
    """CARP validation should require a mapping row with usable VHID and subnet.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        interfaces (Any): Synthetic interface collection returned by the client.
    """
    client = _CarpFlowClient()
    object.__setattr__(client, "get_carp", AsyncMock(return_value={"interfaces": interfaces}))
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_carp(user_input=_make_basic_carp_input())

    assert result["type"] == "form"
    assert result["errors"] is not None
    assert result["errors"]["base"] == "carp_not_configured"
    client.get_device_unique_id.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "interface",
    [
        {"vhid": 1, "subnet": "192.0.2.1"},
        {"vhid": " 2 ", "subnet": " 192.0.2.2 "},
    ],
)
async def test_async_step_carp_accepts_vip_identity_without_physical_interface(
    monkeypatch: pytest.MonkeyPatch,
    interface: dict[str, Any],
) -> None:
    """CARP validation should accept integer/string VHIDs without interface names.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        interface (dict[str, Any]): Synthetic interface record returned by the client.
    """
    client = _CarpFlowClient()
    object.__setattr__(client, "get_carp", AsyncMock(return_value={"interfaces": [interface]}))
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_carp(user_input=_make_basic_carp_input())

    assert result["type"] == "create_entry"
    assert result["data"][CONF_ENTRY_TYPE] == ENTRY_TYPE_CARP


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "system_info",
    [None, {}, {"name": None}, {"name": ""}, {"name": "  "}, {"name": 123}, []],
)
async def test_async_step_carp_rejects_missing_or_blank_responder_name(
    monkeypatch: pytest.MonkeyPatch,
    system_info: Any,
) -> None:
    """CARP validation should require a usable responder name from system info.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        system_info (Any): Synthetic system-information response.
    """
    client = _CarpFlowClient()
    object.__setattr__(client, "get_system_info", AsyncMock(return_value=system_info))
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    result = await flow.async_step_carp(user_input=_make_basic_carp_input())

    assert result["type"] == "form"
    assert result["errors"] is not None
    assert result["errors"]["base"] == "carp_responder_unavailable"


@pytest.mark.asyncio
async def test_async_step_carp_custom_name_does_not_waive_responder_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A custom entry name should not bypass required responder metadata.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient()
    object.__setattr__(client, "get_system_info", AsyncMock(return_value={"name": "  "}))
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    user_input = _make_basic_carp_input()
    user_input[CONF_NAME] = "Custom CARP"

    result = await flow.async_step_carp(user_input=user_input)

    assert result["type"] == "form"
    assert result["errors"] is not None
    assert result["errors"]["base"] == "carp_responder_unavailable"


def test_validation_error_details_maps_carp_responder_unavailable() -> None:
    """Responder validation errors should use their dedicated form error key."""
    result = cf_mod._get_validation_error_details(
        cf_mod.OPNsenseCarpResponderUnavailableError("missing responder"),
        _make_basic_carp_input(),
    )

    assert result is not None
    assert result[0] == "carp_responder_unavailable"
    assert result[1] == "Unable to determine the active CARP responder"


def test_validation_error_details_below_min_firmware_reports_aiopnsense_minimum(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Below-minimum errors should name the minimum firmware reported by aiopnsense.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    requirements = OPNsenseClient.FirmwareRequirements(minimum="30.1", recommended="30.4.2")
    monkeypatch.setattr(
        OPNsenseClient, "get_firmware_requirements", staticmethod(lambda: requirements)
    )
    user_input = {**_make_basic_carp_input(), CONF_FIRMWARE_VERSION: "30.0"}

    result = cf_mod._get_validation_error_details(
        aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"), user_input
    )

    assert result == (
        "below_min_firmware",
        f"OPNsense Firmware of 30.0 is below the minimum supported version of {requirements.minimum}",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["device", "carp", "reconfigure_device", "reconfigure_carp"])
async def test_config_flow_forms_expose_aiopnsense_minimum_firmware(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    step: str,
) -> None:
    """Config-flow forms should pass aiopnsense's minimum firmware to their descriptions.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        step (str): Config-flow step whose form is rendered.
    """
    requirements = OPNsenseClient.FirmwareRequirements(minimum="30.1", recommended="30.4.2")
    monkeypatch.setattr(
        OPNsenseClient, "get_firmware_requirements", staticmethod(lambda: requirements)
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()

    if step == "device":
        result = await flow.async_step_device(None)
    elif step == "carp":
        result = await flow.async_step_carp(None)
    else:
        config_entry = make_config_entry(
            data={
                CONF_URL: "https://x",
                CONF_USERNAME: "u",
                CONF_PASSWORD: "p",
                CONF_DEVICE_UNIQUE_ID: "device-1",
                **({CONF_ENTRY_TYPE: ENTRY_TYPE_CARP} if step == "reconfigure_carp" else {}),
            },
            options={},
            unique_id="device-1",
        )
        object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
        result = await flow.async_step_reconfigure(None)

    assert result["type"] == "form"
    assert result["description_placeholders"] is not None
    assert result["description_placeholders"]["min_firmware"] == requirements.minimum


def test_config_flow_uses_installed_aiopnsense_minimum_firmware() -> None:
    """Without patching, the error text should use the installed aiopnsense minimum."""
    result = cf_mod._get_validation_error_details(
        aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"),
        {**_make_basic_carp_input(), CONF_FIRMWARE_VERSION: "1.0"},
    )

    assert result is not None
    assert result[1].endswith(OPNsenseClient.get_firmware_requirements().minimum)


@pytest.mark.asyncio
async def test_async_step_carp_rejects_below_min_firmware(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Below-minimum firmware in CARP mode should map to below_min_firmware.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient(
        firmware_version="0.1.0",
        validate_error=aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"),
    )
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    result = await flow.async_step_carp(user_input=_make_basic_carp_input())

    assert result["type"] == "form"
    assert result["errors"] is not None
    assert result["errors"]["base"] == "below_min_firmware"
    assert result["description_placeholders"] is not None
    assert result["description_placeholders"]["firmware"] == "0.1.0"


@pytest.mark.asyncio
async def test_setup_granular_sync_reports_rejected_firmware(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Firmware rejected after the device step should be named in the Granular Sync form.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient(
        firmware_version="0.1.0",
        validate_error=aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"),
    )
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow._config = {**_make_basic_device_input(), CONF_FIRMWARE_VERSION: "26.1.11"}

    result = await flow.async_step_granular_sync({CONF_SYNC_TELEMETRY: True})

    assert result["errors"] == {"base": "below_min_firmware"}
    assert result["description_placeholders"] == {
        "firmware": "0.1.0",
        "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
    }


@pytest.mark.asyncio
async def test_async_step_carp_aborts_on_duplicate_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CARP flow should use abort-by-URL dedupe for existing entries.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)

    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    abort_match = MagicMock(side_effect=AbortFlow("already_configured"))
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)

    with pytest.raises(AbortFlow, match="already_configured"):
        await flow.async_step_carp(user_input=_make_basic_carp_input())

    abort_match.assert_called_once()


@pytest.mark.asyncio
async def test_validate_input_can_map_carp_not_configured_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_input should map CARP payload errors to base key carp_not_configured.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    async def _raise(*_args: object, **_kwargs: object) -> Never:
        """Raise the CARP validation error requested by the test.

        Args:
            _args (object): Additional positional arguments accepted by the test double.
            _kwargs (object): Additional keyword arguments accepted by the test double.

        Returns:
            Never: This test double always raises and never returns.

        Raises:
            cf_mod.OPNsenseCarpNotConfiguredError: Always raised to exercise CARP error mapping.
        """
        raise cf_mod.OPNsenseCarpNotConfiguredError("No CARP VIPs were returned")

    monkeypatch.setattr(cf_mod, "_validate_carp_client_details", _raise)
    errors: dict[str, str] = {}
    result = await cf_mod.validate_input(
        hass=MagicMock(),
        user_input=_make_basic_carp_input(),
        errors=errors,
        carp=True,
    )
    assert result["base"] == "carp_not_configured"


def test_record_validation_error_sets_base() -> None:
    """_record_validation_error should set errors['base']."""
    errors: dict[str, str] = {}
    cf_mod._record_validation_error(errors=errors, key="test_key", message="an msg")
    assert errors.get("base") == "test_key"


def test_build_carp_input_schema_defaults_and_rejects_unknown_fields() -> None:
    """CARP schema should apply defaults and ignore unrelated field keys."""
    schema = cf_mod._build_carp_input_schema(
        user_input=None,
        stored_values={
            CONF_URL: "https://stored.example",
            CONF_VERIFY_SSL: False,
            CONF_USERNAME: "stored-user",
            CONF_PASSWORD: "stored-pass",
            CONF_NAME: "Stored Router",
        },
    )
    values = schema({})
    assert values[CONF_URL] == "https://stored.example"
    assert values[CONF_VERIFY_SSL] is False
    assert values[CONF_USERNAME] == "stored-user"
    assert values[CONF_PASSWORD] == "stored-pass"
    assert values[CONF_NAME] == "Stored Router"
    with pytest.raises(vol.Invalid):
        schema({CONF_GRANULAR_SYNC_OPTIONS: True})


def test_build_carp_options_schema_exposes_scan_interval_only() -> None:
    """CARP options schema should only contain scan interval."""
    schema = cf_mod._build_carp_options_schema(user_input=None, stored_options=None)
    values = schema({})
    assert values == {CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL}

    with pytest.raises(vol.Invalid):
        schema({CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_ALL})


@pytest.mark.asyncio
async def test_get_dt_entries_sorts_and_includes_selected(
    monkeypatch: pytest.MonkeyPatch, fake_client: Any
) -> None:
    """Ensure _get_dt_entries returns selected devices first and ARP entries sorted by IP.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
    """
    # Create a client class via fixture and attach a get_arp_entries implementation
    client_cls = fake_client()

    async def _get_arp_entries(self: Any, resolve_hostnames: bool = True) -> Any:
        """Return arp table.

        Returns:
            Any: Configured object produced by the local test double.

        Args:
            self (Any): Flow instance receiving the patched method call.
            resolve_hostnames (bool): Resolve hostnames provided by pytest or the test case.
        """
        return arp_ndp_table(
            [
                arp_ndp_entry("aa:bb:cc:00:00:01", ipv4_address="192.168.1.20", hostname="hostb"),
                arp_ndp_entry("aa:bb:cc:00:00:03", ipv4_address="192.168.1.100", hostname="hostc"),
                arp_ndp_entry("11:22:33:44:55:66", ipv4_address="10.0.0.5"),
                arp_ndp_entry("bb:cc:dd:00:00:02", ipv4_address="192.168.1.10", hostname="hosta"),
            ]
        )

    async def _get_ndp_entries(self: Any) -> Any:
        """Return an empty NDP table.

        Returns:
            Any: Normalized empty table.

        Args:
            self (Any): Flow instance receiving the patched method call.
        """
        return arp_ndp_table()

    client_cls.get_arp_entries = _get_arp_entries
    client_cls.get_ndp_entries = _get_ndp_entries
    patch_opnsense_client(monkeypatch, cf_mod, client_cls)

    hass = MagicMock()
    config = {CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"}
    selected = ["aa:bb:cc:00:00:01"]
    res = await cf_mod._get_dt_entries(hass=hass, config=config, selected_devices=selected)

    # ensure selected device is present and IP-based entries are present
    keys = list(res.keys())
    assert "aa:bb:cc:00:00:01" in keys
    assert "11:22:33:44:55:66" in keys
    # Detected entries are sorted numerically by IP (10.0.0.5 before 192.168.1.10 < 192.168.1.20)
    vals = list(res.values())
    assert vals.index("10.0.0.5 [11:22:33:44:55:66]") < vals.index(
        "hosta [192.168.1.10 | bb:cc:dd:00:00:02]"
    )
    assert vals.index("hosta [192.168.1.10 | bb:cc:dd:00:00:02]") < vals.index(
        "hostb [192.168.1.20 | aa:bb:cc:00:00:01]"
    )
    assert vals.index("hostb [192.168.1.20 | aa:bb:cc:00:00:01]") < vals.index(
        "hostc [192.168.1.100 | aa:bb:cc:00:00:03]"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("arp_table", "selected_devices", "expected"),
    [
        pytest.param(
            arp_ndp_table([arp_ndp_entry("11:22:33:44:55:66", ipv4_address="10.0.0.5")]),
            ["AA-BB-CC-DD-EE-FF"],
            {
                "11:22:33:44:55:66": "10.0.0.5 [11:22:33:44:55:66]",
                "aa:bb:cc:dd:ee:ff": "Not currently detected [aa:bb:cc:dd:ee:ff]",
            },
            id="selected-device-missing-from-arp-keeps-fallback-label",
        ),
        pytest.param(
            arp_ndp_table([arp_ndp_entry("aa:bb:cc:00:00:01", ipv4_address="10.0.0.10")]),
            [],
            {"aa:bb:cc:00:00:01": "10.0.0.10 [aa:bb:cc:00:00:01]"},
            id="normalized-arp-entry-without-hostname",
        ),
        pytest.param(
            arp_ndp_table(
                [
                    arp_ndp_entry("aa:bb:cc:dd:ee", valid_mac=None, ipv4_address="192.0.2.20"),
                    arp_ndp_entry("11:22:33:44:55:66", ipv4_address="192.0.2.10"),
                ]
            ),
            [],
            {"11:22:33:44:55:66": "192.0.2.10 [11:22:33:44:55:66]"},
            id="malformed-arp-mac-skipped-while-valid-entry-remains",
        ),
        pytest.param(
            arp_ndp_table(
                [arp_ndp_entry("aa:bb:cc:00:00:02", ipv4_address="10.0.0.10", hostname="hostb")],
                unparsed_row_count=2,
            ),
            ["AA-BB-CC-DD-EE-FF"],
            {
                "aa:bb:cc:dd:ee:ff": "Not currently detected [aa:bb:cc:dd:ee:ff]",
                "aa:bb:cc:00:00:02": "hostb [10.0.0.10 | aa:bb:cc:00:00:02]",
            },
            id="non-mapping-rows-ignored",
        ),
        pytest.param(
            arp_ndp_table([arp_ndp_entry("11:22:33:44:55:66")]),
            [],
            {"11:22:33:44:55:66": "11:22:33:44:55:66 [11:22:33:44:55:66]"},
            id="mac-only-device",
        ),
        *(
            pytest.param(
                arp_ndp_table([row, arp_ndp_entry("aa:bb:cc:00:00:01", ipv4_address="10.0.0.10")]),
                [],
                {"aa:bb:cc:00:00:01": "10.0.0.10 [aa:bb:cc:00:00:01]"},
                id=row_id,
            )
            for row_id, row in (
                ("row-without-mac-skipped", arp_ndp_entry(None, ipv4_address="10.0.0.9")),
                ("row-hostname-only-skipped", arp_ndp_entry(None, hostname="ghost")),
            )
        ),
    ],
)
async def test_get_dt_entries_builds_device_choices_from_arp_rows(
    monkeypatch: pytest.MonkeyPatch,
    fake_client: Any,
    arp_table: OPNsenseClient.ArpNdpTable,
    selected_devices: list[str],
    expected: dict[str, str],
) -> None:
    """Device choices are keyed by normalized MAC and skip rows that cannot identify a device.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        fake_client (Any): Mock OPNsense client used at the integration boundary.
        arp_table (OPNsenseClient.ArpNdpTable): Normalized ARP table returned by the lookup.
        selected_devices (list[str]): Previously selected MAC addresses.
        expected (dict[str, str]): Expected device choices and labels.
    """
    client = fake_client()()
    client.get_arp_entries = AsyncMock(return_value=arp_table)
    client.get_ndp_entries = AsyncMock(return_value=arp_ndp_table())
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    res = await cf_mod._get_dt_entries(
        hass=MagicMock(),
        config={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        selected_devices=selected_devices,
    )

    assert res == expected


@pytest.mark.asyncio
async def test_get_dt_entries_closes_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """_get_dt_entries should close the client and request propagated errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    class _Client:
        """Fake client that records closure for device-tracker entry tests."""

        last_instance = None

        def __init__(self, *args: object, **kwargs: object) -> None:
            """Capture last created client instance for close assertions.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.
            """
            type(self).last_instance = self
            self.throw_errors = kwargs.get("throw_errors")
            self.async_close = AsyncMock()

        async def get_arp_entries(self, resolve_hostnames: bool = True) -> Any:
            """Return an empty ARP table for close-path testing.

            Args:
                resolve_hostnames (bool): Hostname-resolution flag passed by caller and ignored.

            Returns:
                Any: Empty normalized ARP table.
            """
            return arp_ndp_table()

        async def get_ndp_entries(self) -> Any:
            """Return an empty NDP table for close-path testing.

            Returns:
                Any: Empty normalized NDP table.
            """
            return arp_ndp_table()

    patch_opnsense_client(monkeypatch, cf_mod, _Client)

    await cf_mod._get_dt_entries(
        hass=MagicMock(),
        config={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        selected_devices=[],
    )
    assert _Client.last_instance is not None
    assert _Client.last_instance.throw_errors is True
    _Client.last_instance.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_validate_client_details_closes_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """_validate_client_details should always close the temporary client.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    class _Client:
        """Fake client that records closure for validation cleanup tests."""

        last_instance = None

        def __init__(self, *args: object, **kwargs: object) -> None:
            """Capture last created client instance for close assertions.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.
            """
            type(self).last_instance = self
            self.validate = AsyncMock()
            self.async_close = AsyncMock()

        async def get_host_firmware_version(self) -> str:
            """Return firmware that passes minimum-version validation.

            Returns:
                str: Firmware version used by the test.
            """
            return "26.1.1"

        async def get_system_info(self) -> Any:
            """Return minimal system metadata for name derivation.

            Returns:
                Any: Mapping containing router display name.
            """
            return {"name": "OPNsense"}

        async def get_device_unique_id(
            self, _expected_id: str | None = None, **_kwargs: Any
        ) -> str:
            """Return deterministic device identifier for validation.

            Args:
                _expected_id (str | None): Expected device ID from caller and ignored in this stub.
                _kwargs (Any): Additional keyword arguments accepted by the test double.

            Returns:
                str: Fake device identifier.
            """
            return "dev123"

    patch_opnsense_client(monkeypatch, cf_mod, _Client)

    user_input = {
        CONF_URL: "https://router.example",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
        CONF_GRANULAR_SYNC_OPTIONS: False,
    }
    await cf_mod._validate_client_details(
        hass=MagicMock(),
        user_input=user_input,
    )
    assert _Client.last_instance is not None
    _Client.last_instance.validate.assert_awaited_once()
    _Client.last_instance.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_validate_client_details_raises_when_device_id_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_validate_client_details should reject clients that return no Device ID.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    class _Client:
        """Fake client that returns no device ID for validation tests."""

        last_instance = None

        def __init__(self, *args: object, **kwargs: object) -> None:
            """Capture the created client instance.

            Args:
                args (object): Additional positional arguments accepted by the test double.
                kwargs (object): Additional keyword arguments accepted by the test double.
            """
            type(self).last_instance = self
            self.validate = AsyncMock()
            self.async_close = AsyncMock()

        async def get_host_firmware_version(self) -> str:
            """Return firmware that passes minimum-version validation.

            Returns:
                str: Synthetic identifier, URL, or text exposed by the test double.
            """
            return "26.1.1"

        async def get_system_info(self) -> dict[str, str]:
            """Return minimal system metadata for validation.

            Returns:
                dict[str, str]: Synthetic string-valued API record.
            """
            return {"name": "OPNsense"}

        async def get_device_unique_id(self, expected_id: str | None = None) -> str:
            """Return an empty device identifier.

            Returns:
                str: Synthetic identifier, URL, or text exposed by the test double.

            Args:
                expected_id (str | None): Expected device ID supplied by validation and ignored.
            """
            return ""

    patch_opnsense_client(monkeypatch, cf_mod, _Client)

    user_input = {
        CONF_URL: "https://router.example",
        CONF_USERNAME: "u",
        CONF_PASSWORD: "p",
    }
    with pytest.raises(OPNsenseMissingDeviceUniqueID):
        await cf_mod._validate_client_details(hass=MagicMock(), user_input=user_input)

    assert _Client.last_instance is not None
    _Client.last_instance.async_close.assert_awaited_once()


def test_build_user_input_and_granular_and_options_schemas_defaults() -> None:
    """Verify the schema builders accept empty input and return defaults where applicable."""
    uis = None
    # user input schema should provide keys and defaults
    schema = cf_mod._build_user_input_schema(user_input=uis)
    validated = schema({})
    assert CONF_URL in validated

    # granular sync schema
    gschema = cf_mod._build_granular_sync_schema(user_input=None)
    gvalidated = gschema({})
    # every granular item should be present (defaults applied)
    for item in GRANULAR_SYNC_ITEMS:
        assert item in gvalidated
    assert gvalidated[CONF_SYNC_LIVE_TRAFFIC] is True
    assert gvalidated[CONF_SYNC_SMART] is True
    assert gvalidated[CONF_SYNC_TELEMETRY] is True
    gvalidated = gschema(
        {CONF_SYNC_LIVE_TRAFFIC: False, CONF_SYNC_SMART: False},
    )
    assert gvalidated[CONF_SYNC_LIVE_TRAFFIC] is False
    assert gvalidated[CONF_SYNC_SMART] is False

    # options init schema: test clamping/coercion for scan interval
    oschema = cf_mod._build_options_init_schema(user_input=None)
    out = oschema({})
    assert CONF_SCAN_INTERVAL in out
    assert CONF_DEVICE_TRACKING_MODE in out


def test_schema_builders_preserve_submitted_values_before_stored_values() -> None:
    """Schema defaults should prefer submitted values, then stored values, then constants."""
    user_schema = cf_mod._build_user_input_schema(
        user_input={
            CONF_URL: "https://submitted.example",
            CONF_GRANULAR_SYNC_OPTIONS: False,
        },
        stored_values={
            CONF_URL: "https://stored.example",
            CONF_GRANULAR_SYNC_OPTIONS: True,
        },
    )
    user_values = user_schema({})
    assert user_values[CONF_URL] == "https://submitted.example"
    assert user_values[CONF_GRANULAR_SYNC_OPTIONS] is False

    granular_schema = cf_mod._build_granular_sync_schema(
        user_input={CONF_SYNC_SMART: False, CONF_SYNC_LIVE_TRAFFIC: False},
        stored_values={
            CONF_SYNC_SMART: True,
            CONF_SYNC_LIVE_TRAFFIC: True,
            CONF_SYNC_TELEMETRY: False,
        },
    )
    granular_values = granular_schema({})
    assert granular_values[CONF_SYNC_SMART] is False
    assert granular_values[CONF_SYNC_LIVE_TRAFFIC] is False
    assert granular_values[CONF_SYNC_TELEMETRY] is False

    options_schema = cf_mod._build_options_init_schema(
        user_input={
            CONF_SCAN_INTERVAL: 45,
            CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_SELECTED,
        },
        stored_config={CONF_GRANULAR_SYNC_OPTIONS: True},
        stored_options={
            CONF_SCAN_INTERVAL: 120,
            CONF_DEVICE_TRACKER_ENABLED: True,
            CONF_DEVICES: [],
        },
    )
    options_values = options_schema({})
    assert options_values[CONF_SCAN_INTERVAL] == 45
    assert options_values[CONF_DEVICE_TRACKING_MODE] == DEVICE_TRACKING_MODE_SELECTED
    assert options_values[CONF_GRANULAR_SYNC_OPTIONS] is True


@pytest.mark.parametrize(
    ("stored_options", "field", "expected"),
    [
        (
            {CONF_SCAN_INTERVAL: 1000},
            CONF_SCAN_INTERVAL,
            300,
        ),
        (
            {CONF_DEVICE_TRACKER_SCAN_INTERVAL: 5},
            CONF_DEVICE_TRACKER_SCAN_INTERVAL,
            30,
        ),
        (
            {CONF_DEVICE_TRACKER_CONSIDER_HOME: 5000},
            CONF_DEVICE_TRACKER_CONSIDER_HOME,
            3600,
        ),
    ],
)
def test_options_schema_clamps_legacy_stored_defaults(
    stored_options: dict[str, Any], field: str, expected: int
) -> None:
    """_build_options_init_schema should clamp legacy stored defaults into range.

    Args:
        stored_options (dict[str, Any]): Existing options migrated by the scenario.
        field (str): Options field whose stored value is checked.
        expected (int): Outcome asserted by the parameterized scenario.
    """
    oschema = cf_mod._build_options_init_schema(
        user_input=None,
        stored_options=stored_options,
    )

    validated = oschema({})
    assert validated[field] == expected


@pytest.mark.parametrize(
    "option_key",
    list(OPTIONS_INIT_NUMBER_BOUNDS),
)
def test_options_init_schema_boundaries_match_keyed_lookup(option_key: str) -> None:
    """Selector bounds for options should come from keyed bounds lookup values.

    Args:
        option_key (str): Configuration option removed by the migration.
    """
    oschema = cf_mod._build_options_init_schema(user_input=None)
    minimum, maximum = OPTIONS_INIT_NUMBER_BOUNDS[option_key]

    assert oschema({option_key: minimum}).get(option_key) == minimum
    assert oschema({option_key: maximum}).get(option_key) == maximum

    with pytest.raises(vol.Invalid):
        oschema({option_key: minimum - 1})
    with pytest.raises(vol.Invalid):
        oschema({option_key: maximum + 1})


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(None, id="none"),
        pytest.param("invalid", id="invalid-string"),
    ],
)
def test_normalize_int_option_invalid_values_fall_back_to_minimum(value: Any) -> None:
    """Invalid persisted numeric options should fall back to the selector minimum.

    Args:
        value (Any): Input value exercised by the helper.
    """
    assert cf_mod._normalize_int_option(value, 5, 3600) == 5


def test_async_get_options_flow_returns_options_flow() -> None:
    """async_get_options_flow should return an OPNsenseOptionsFlow instance."""
    cfg = MagicMock()
    res = cf_mod.OPNsenseConfigFlow.async_get_options_flow(cfg)
    assert isinstance(res, cf_mod.OPNsenseOptionsFlow)


@pytest.mark.asyncio
async def test_options_flow_init_for_carp_entry_only_allows_scan_interval(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """CARP options init should render scan interval form and skip device-tracker fields.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    cfg = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={CONF_SCAN_INTERVAL: 45},
    )
    flow = _make_options_flow(cfg)
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)

    res = await flow.async_step_init()

    assert res["type"] == "form"
    assert res["step_id"] == "init"
    assert res["description_placeholders"]["options_scope"] == (
        "scan interval only for this CARP VIP entry"
    )
    data = res["data_schema"]({})
    assert data == {CONF_SCAN_INTERVAL: 45}


@pytest.mark.asyncio
async def test_options_flow_init_for_carp_entry_saves_scan_interval(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Submitting CARP options should normalize scan interval and preserve unrelated options.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    cfg = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={
            CONF_SCAN_INTERVAL: 60,
            CONF_DEVICE_TRACKER_ENABLED: False,
            CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_SELECTED,
        },
    )
    flow = _make_options_flow(cfg)
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)

    res = await flow.async_step_init(user_input={CONF_SCAN_INTERVAL: 120})

    assert res["type"] == "create_entry"
    assert flow._options == {
        CONF_SCAN_INTERVAL: 120,
        CONF_DEVICE_TRACKER_ENABLED: False,
        CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_SELECTED,
    }


@pytest.mark.asyncio
async def test_options_flow_init_with_user_triggers_update() -> None:
    """Submitting user input to async_step_init should update entry and create entry."""
    cfg = MagicMock()
    cfg.data = {CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"}
    cfg.options = {CONF_DEVICE_TRACKER_ENABLED: False}

    flow = _make_options_flow(cfg)

    # populate internals to avoid Home Assistant property lookups in this unit test
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)

    user_input = {CONF_SCAN_INTERVAL: 30}
    res = await flow.async_step_init(user_input=user_input)

    # should have called update_entry and returned create_entry
    flow.hass.config_entries.async_update_entry.assert_called()
    assert res["type"] == "create_entry"
    assert flow._options.get(CONF_SCAN_INTERVAL) == 30
    assert isinstance(flow._options.get(CONF_SCAN_INTERVAL), int)


@pytest.mark.asyncio
async def test_options_flow_init_for_device_shows_resolved_description_scope(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Device options form render should include normal options-scope description placeholders.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options={},
    )
    flow = _make_options_flow(cfg)
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)

    res = await flow.async_step_init()

    assert res["type"] == "form"
    assert res["step_id"] == "init"
    assert res["description_placeholders"]["options_scope"] == (
        "all available integration and device-tracker options"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        (CONF_SCAN_INTERVAL, 30.0),
        (CONF_DEVICE_TRACKER_SCAN_INTERVAL, 150.0),
        (CONF_DEVICE_TRACKER_CONSIDER_HOME, 120.0),
    ],
)
async def test_options_flow_init_normalizes_numeric_values(field: str, value: float) -> None:
    """Submitting numeric options should persist integer values.

    Args:
        field (str): Options field whose stored value is checked.
        value (float): Input value exercised by the helper.
    """
    cfg = MagicMock()
    cfg.data = {CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"}
    cfg.options = {CONF_DEVICE_TRACKER_ENABLED: False}

    flow = _make_options_flow(cfg)
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)

    res = await flow.async_step_init(user_input={field: value})

    flow.hass.config_entries.async_update_entry.assert_called()
    assert res["type"] == "create_entry"
    assert flow._options[field] == int(value)
    assert isinstance(flow._options[field], int)


@pytest.mark.asyncio
async def test_options_flow_granular_sync_calls_validate_and_updates(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """async_step_granular_sync should validate, update the entry, and keep credentials out of the log.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        caplog (pytest.LogCaptureFixture): pytest fixture capturing log output.
    """
    cfg = MagicMock()
    cfg.data = {CONF_URL: "https://x", CONF_USERNAME: "test-key", CONF_PASSWORD: "test-secret"}
    cfg.options = {CONF_DEVICE_TRACKER_ENABLED: False}

    flow = _make_options_flow(cfg)

    # monkeypatch validate_input to return no errors
    async def fake_validate(
        hass: HomeAssistant, user_input: Any, errors: Any, **_kwargs: Any
    ) -> Any:
        """Return an empty error mapping so the options flow can proceed.

        Returns:
            Any: Configured object produced by the local test double.

        Args:
            hass (HomeAssistant): Home Assistant instance that owns the integration state, entity
                registry, and services.
            user_input (Any): Values submitted for the current configuration or options flow step.
            errors (Any): Mutable error mapping that would normally be populated by validation.
            _kwargs (Any): Additional keyword arguments accepted by the test double.
        """
        return {}

    monkeypatch.setattr(cf_mod, "validate_input", fake_validate)

    # use an actual granular sync key present in the module
    gkey = next(iter(GRANULAR_SYNC_ITEMS))
    # populate internals so the flow method doesn't access Home Assistant internals
    flow._config = dict(cfg.data)
    flow._options = dict(cfg.options)
    user_input = {gkey: True}
    caplog.set_level("DEBUG")
    res = await flow.async_step_granular_sync(user_input=user_input)
    flow.hass.config_entries.async_update_entry.assert_called()
    assert res["type"] == "create_entry"
    assert "test-key" not in caplog.text
    assert "test-secret" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "step", [pytest.param("init", marks=requires_conditional_fields), "granular_sync"]
)
async def test_options_flow_reports_rejected_firmware(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    step: str,
) -> None:
    """The below-minimum error should name the detected firmware, not the one stored at setup.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        step (str): Options-flow step that validates the submitted categories.
    """
    client = _CarpFlowClient(
        firmware_version="0.1.0",
        validate_error=aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"),
    )
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    cfg = make_config_entry(
        data={**_make_basic_device_input(), CONF_FIRMWARE_VERSION: "26.1.11"}, options={}
    )
    flow = _make_options_flow(cfg)
    flow._config = dict(cfg.data)

    if step == "init":
        result = await flow.async_step_init(
            {
                CONF_GRANULAR_SYNC_OPTIONS: True,
                cf_mod.GRANULAR_SYNC_SECTION: {CONF_SYNC_TELEMETRY: True},
            }
        )
    else:
        result = await flow.async_step_granular_sync({CONF_SYNC_TELEMETRY: True})

    assert result["step_id"] == step
    assert result["errors"] == {"base": "below_min_firmware"}
    placeholders = result["description_placeholders"]
    assert placeholders["firmware"] == "0.1.0"
    assert placeholders["min_firmware"] == OPNsenseClient.get_firmware_requirements().minimum
    client.async_close.assert_awaited_once()


@pytest.mark.parametrize(
    ("exception_factory", "expected_base_error"),
    [
        (aiopnsense_exceptions.OPNsenseConnectionError, "cannot_connect"),
        (aiopnsense_exceptions.OPNsenseInvalidAuth, "invalid_auth"),
        (OPNsenseSSLError, "cannot_connect_ssl"),
        (aiopnsense_exceptions.OPNsensePrivilegeMissing, "privilege_missing"),
        (aiopnsense_exceptions.OPNsenseTimeoutError, "connect_timeout"),
    ],
    ids=[
        "cannot_connect",
        "invalid_auth",
        "ssl",
        "privilege_missing",
        "timeout",
    ],
)
@pytest.mark.asyncio
async def test_device_tracker_handles_both_neighbor_lookup_failures(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    fake_client: Any,
    exception_factory: type[OPNsenseError],
    expected_base_error: str,
) -> None:
    """Failures reading both neighbor tables should map to device-picker form errors.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        fake_client (Any): Factory for a fake OPNsense client.
        exception_factory (type[OPNsenseError]): Factory creating the injected backend failure.
        expected_base_error (str): Base-flow error expected after validation.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options={CONF_DEVICES: ["AA-BB-CC-DD-EE-FF"]},
    )
    client = fake_client()()
    client.get_arp_entries = AsyncMock(side_effect=exception_factory("ARP lookup failed"))
    client.get_ndp_entries = AsyncMock(
        side_effect=aiopnsense_exceptions.OPNsenseConnectionError("NDP lookup failed")
    )
    client.async_close = AsyncMock()
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    res = await _make_device_tracker_options_flow(cfg).async_step_device_tracker()
    assert res["type"] == "form"
    assert res["errors"]["base"] == expected_base_error
    validated = res["data_schema"]({})
    assert validated[CONF_DEVICES] == ["aa:bb:cc:dd:ee:ff"]
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("arp_table", "ndp_table", "expected_label_parts"),
    [
        pytest.param(
            arp_ndp_table(),
            arp_ndp_table(
                [
                    arp_ndp_entry(
                        "aa:bb:cc:dd:ee:ff", ipv6_address="fe80::1%em0", manufacturer="vendor"
                    )
                ]
            ),
            ["fe80::1%em0", "vendor"],
            id="ipv6-only",
        ),
        pytest.param(
            arp_ndp_table(
                [arp_ndp_entry("aa:bb:cc:dd:ee:ff", ipv4_address="192.0.2.10", hostname="phone")]
            ),
            arp_ndp_table(
                [
                    arp_ndp_entry(
                        "aa:bb:cc:dd:ee:ff", ipv6_address="2001:db8::1", manufacturer="vendor"
                    ),
                    arp_ndp_entry("aa:bb:cc:dd:ee:ff", ipv6_address="2001:db8::2"),
                ]
            ),
            ["phone", "192.0.2.10", "2001:db8::1", "2001:db8::2", "vendor"],
            id="dual-stack-multiple-addresses",
        ),
    ],
)
async def test_device_tracker_picker_groups_neighbor_addresses_by_mac(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    fake_client: Any,
    arp_table: OPNsenseClient.ArpNdpTable,
    ndp_table: OPNsenseClient.ArpNdpTable,
    expected_label_parts: list[str],
) -> None:
    """The picker exposes one normalized MAC choice containing all observed addresses.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace client construction.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock entry.
        fake_client (Any): Factory for a fake OPNsense client.
        arp_table (OPNsenseClient.ArpNdpTable): Normalized observed IPv4 neighbors.
        ndp_table (OPNsenseClient.ArpNdpTable): Normalized observed IPv6 neighbors.
        expected_label_parts (list[str]): Meaningful device details displayed in the picker.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options={},
    )
    client = fake_client()()
    client.get_arp_entries = AsyncMock(return_value=arp_table)
    client.get_ndp_entries = AsyncMock(return_value=ndp_table)
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    result = await _make_device_tracker_options_flow(cfg).async_step_device_tracker()

    assert result["type"] == "form"
    choices = _device_tracker_selector_options(result)
    assert set(choices) == {"aa:bb:cc:dd:ee:ff"}
    for label_part in ["aa:bb:cc:dd:ee:ff", *expected_label_parts]:
        assert label_part in choices["aa:bb:cc:dd:ee:ff"]


@pytest.mark.asyncio
async def test_device_tracker_picker_filters_malformed_ndp_rows(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    fake_client: Any,
) -> None:
    """Malformed NDP rows should not become selectable device choices.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace client construction.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock entry.
        fake_client (Any): Factory for a fake OPNsense client.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options={},
    )
    client = fake_client()()
    client.get_arp_entries = AsyncMock(return_value=arp_ndp_table())
    client.get_ndp_entries = AsyncMock(
        return_value=arp_ndp_table(
            [
                arp_ndp_entry("not-a-mac", valid_mac=None, ipv6_address="2001:db8::1"),
                arp_ndp_entry("aa:bb:cc:dd:ee", valid_mac=None, ipv6_address="2001:db8::2"),
                arp_ndp_entry("aa:bb:cc:dd:ee:01", ipv6_address=None),
                arp_ndp_entry("aa:bb:cc:dd:ee:02", ipv4_address="192.0.2.2"),
            ],
            unparsed_row_count=1,
        )
    )
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    result = await _make_device_tracker_options_flow(cfg).async_step_device_tracker()

    assert _device_tracker_selector_options(result) == {}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failed_family", "other_family_table", "selected_devices", "expected_mac", "expected_label"),
    [
        pytest.param(
            "arp",
            arp_ndp_table([arp_ndp_entry("aa:bb:cc:dd:ee:ff", ipv6_address="2001:db8::1")]),
            [],
            "aa:bb:cc:dd:ee:ff",
            "2001:db8::1",
            id="arp-fails-ndp-populated",
        ),
        pytest.param(
            "ndp",
            arp_ndp_table([arp_ndp_entry("11:22:33:44:55:66", ipv4_address="192.0.2.20")]),
            [],
            "11:22:33:44:55:66",
            "192.0.2.20",
            id="ndp-fails-arp-populated",
        ),
        pytest.param(
            "arp",
            arp_ndp_table(),
            ["AA-BB-CC-DD-EE-FF"],
            "aa:bb:cc:dd:ee:ff",
            "aa:bb:cc:dd:ee:ff",
            id="arp-fails-ndp-empty-preserves-selection",
        ),
        pytest.param(
            "ndp",
            arp_ndp_table(),
            ["AA-BB-CC-DD-EE-FF"],
            "aa:bb:cc:dd:ee:ff",
            "aa:bb:cc:dd:ee:ff",
            id="ndp-fails-arp-empty-preserves-selection",
        ),
    ],
)
async def test_device_tracker_picker_keeps_successful_family_on_lookup_failure(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    fake_client: Any,
    failed_family: str,
    other_family_table: OPNsenseClient.ArpNdpTable,
    selected_devices: list[str],
    expected_mac: str,
    expected_label: str,
) -> None:
    """A failed lookup leaves the other family's choices and selected devices intact.

    Args:
        monkeypatch (pytest.MonkeyPatch): Pytest fixture used to replace client construction.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock entry.
        fake_client (Any): Factory for a fake OPNsense client.
        failed_family (str): Neighbor-table family configured to fail.
        other_family_table (OPNsenseClient.ArpNdpTable): Normalized table returned by the
            successful neighbor lookup.
        selected_devices (list[str]): Previously selected MAC addresses.
        expected_mac (str): Expected selectable device value.
        expected_label (str): Expected address or selected MAC in the rendered label.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options={CONF_DEVICES: selected_devices},
    )
    client = fake_client()()
    if failed_family == "arp":
        client.get_arp_entries = AsyncMock(
            side_effect=aiopnsense_exceptions.OPNsenseConnectionError("ARP unavailable")
        )
        client.get_ndp_entries = AsyncMock(return_value=other_family_table)
    else:
        client.get_arp_entries = AsyncMock(return_value=other_family_table)
        client.get_ndp_entries = AsyncMock(
            side_effect=aiopnsense_exceptions.OPNsenseConnectionError("NDP unavailable")
        )
    client.async_close = AsyncMock()
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    result = await _make_device_tracker_options_flow(cfg).async_step_device_tracker()

    assert result["type"] == "form"
    assert result["errors"] == {}
    choices = _device_tracker_selector_options(result)
    assert set(choices) == {expected_mac}
    assert expected_label in choices[expected_mac]
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
async def test_options_flow_device_tracker_user_input(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """When user submits manual devices, they should be parsed and saved to options.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    # Build a fake config_entry using shared factory
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        options={CONF_DEVICE_TRACKER_ENABLED: True, CONF_DEVICES: []},
    )

    flow = _make_options_flow(config_entry)

    # emulate what async_step_init would do: populate _config and _options from entry
    flow._config = dict(config_entry.data)
    flow._options = dict(config_entry.options)

    user_input = {
        CONF_MANUAL_DEVICES: "aa:bb:cc:dd:ee:ff\nbad\n11:22:33:44:55:66",
        CONF_DEVICES: ["11:22:33:44:55:66"],
    }

    result = await flow.async_step_device_tracker(user_input=user_input)

    # flow should have returned a create_entry
    assert result["type"] == "create_entry"

    # The flow should have parsed manual devices into _options
    assert CONF_DEVICES in flow._options
    assert "aa:bb:cc:dd:ee:ff" in flow._options[CONF_DEVICES]
    assert "11:22:33:44:55:66" in flow._options[CONF_DEVICES]
    assert flow._options[CONF_DEVICES] == ["11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff"]


@pytest.mark.asyncio
async def test_options_flow_device_tracker_track_all_clears_device_list(
    make_config_entry: Callable[..., MockConfigEntry],
) -> None:
    """Track-all mode from init should persist the legacy empty-device-list behavior.

    Args:
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        options={
            CONF_DEVICE_TRACKER_ENABLED: True,
            CONF_DEVICES: ["aa:bb:cc:dd:ee:ff"],
        },
    )

    flow = _make_options_flow(config_entry)
    flow._config = dict(config_entry.data)
    flow._options = dict(config_entry.options)

    result = await flow.async_step_init(
        user_input={
            CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_ALL,
            CONF_GRANULAR_SYNC_OPTIONS: False,
        }
    )

    assert result["type"] == "create_entry"
    assert flow._options[CONF_DEVICES] == []


@pytest.mark.asyncio
async def test_options_flow_init_selected_mode_shows_picker_step(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Selected-only mode should continue to the device picker step.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        },
        options={CONF_DEVICE_TRACKER_ENABLED: False, CONF_DEVICES: []},
    )
    flow = _make_options_flow(config_entry)
    monkeypatch.setattr(cf_mod, "_get_dt_entries", AsyncMock(return_value={}))

    result = await flow.async_step_init(
        user_input={
            CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_SELECTED,
            CONF_GRANULAR_SYNC_OPTIONS: False,
        }
    )
    assert result["type"] == "form"
    assert result["step_id"] == "device_tracker"


@pytest.mark.asyncio
async def test_reconfigure_updates_entry_when_validation_succeeds(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Successful reconfigure submissions should update and abort the flow.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "device-1",
        },
        options={},
        unique_id="device-1",
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(return_value={})
    set_unique_id = AsyncMock()
    update_and_abort = MagicMock(return_value={"type": "abort", "reason": "reconfigure_successful"})

    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    object.__setattr__(flow, "async_set_unique_id", set_unique_id)
    object.__setattr__(flow, "_abort_if_unique_id_mismatch", lambda: None)
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        }
    )

    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    validate.assert_awaited_once()
    validate_call = validate.await_args
    assert validate_call is not None
    assert validate_call.kwargs["expected_id"] == "device-1"
    set_unique_id.assert_awaited_once_with("device-1")
    update_and_abort.assert_called_once_with(
        entry=config_entry,
        data={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "device-1",
        },
    )


@pytest.mark.asyncio
async def test_reconfigure_device_aborts_on_carp_url_conflict(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """Device reconfigure should reject a changed URL used by a CARP entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://old.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_DEVICE_UNIQUE_ID: "device-1",
        },
        options={},
        unique_id="device-1",
    )
    existing_entry = make_config_entry(
        data={
            CONF_URL: "https://router.example:443",
            CONF_USERNAME: "carp-user",
            CONF_PASSWORD: "carp-pass",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    validate = AsyncMock(return_value={})
    set_unique_id = AsyncMock()
    update_and_abort = MagicMock()

    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    object.__setattr__(flow, "async_set_unique_id", set_unique_id)
    object.__setattr__(flow, "_abort_if_unique_id_mismatch", lambda: None)
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
        }
    )

    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"
    validate.assert_awaited_once()
    flow.hass.config_entries.async_entries.assert_called_once_with(DOMAIN)
    set_unique_id.assert_not_awaited()
    update_and_abort.assert_not_called()


@pytest.mark.asyncio
async def test_reconfigure_carp_updates_entry_without_unique_id_checks(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure should validate with CARP mode and skip unique-id checks.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_FIRMWARE_VERSION: "26.1.11",
            CONF_NAME: "Router CARP VIP",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(return_value={})
    set_unique_id = AsyncMock()
    update_and_abort = MagicMock(return_value={"type": "abort", "reason": "reconfigure_successful"})

    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    object.__setattr__(flow, "async_set_unique_id", set_unique_id)
    object.__setattr__(flow, "_abort_if_unique_id_mismatch", lambda: None)
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_NAME: "Renamed CARP VIP",
            CONF_URL: "https://carp-router.example",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    validate.assert_awaited_once()
    validate_call = validate.await_args
    assert validate_call is not None
    assert validate_call.kwargs["carp"] is True
    assert "expected_id" not in validate_call.kwargs
    set_unique_id.assert_not_awaited()
    update_and_abort.assert_called_once_with(
        entry=config_entry,
        title="Renamed CARP VIP",
        data={
            CONF_URL: "https://carp-router.example",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_FIRMWARE_VERSION: "26.1.11",
            CONF_NAME: "Renamed CARP VIP",
            CONF_VERIFY_SSL: True,
        },
    )


@pytest.mark.asyncio
async def test_reconfigure_carp_aborts_on_device_url_conflict(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure should reject a changed URL used by a device entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://old-carp.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    existing_entry = make_config_entry(
        data={
            CONF_URL: "http://router.example:80",
            CONF_USERNAME: "device-user",
            CONF_PASSWORD: "device-pass",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[existing_entry])
    validate = AsyncMock(return_value={})
    abort_match = MagicMock(return_value={"type": "abort", "reason": "already_configured"})
    update_and_abort = MagicMock()

    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "http://router.example",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result["type"] == "abort"
    assert result["reason"] == "carp_device_url_conflict"
    validate.assert_awaited_once()
    flow.hass.config_entries.async_entries.assert_called_once_with(DOMAIN)
    abort_match.assert_not_called()
    update_and_abort.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("entry_type", [ENTRY_TYPE_DEVICE, ENTRY_TYPE_CARP])
async def test_reconfigure_reports_rejected_firmware(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    entry_type: str,
) -> None:
    """The below-minimum error should name the detected firmware, not the one stored at setup.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        entry_type (str): Type of the config entry being reconfigured.
    """
    client = _CarpFlowClient(
        firmware_version="0.1.0",
        validate_error=aiopnsense_exceptions.OPNsenseBelowMinFirmware("too old"),
    )
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    config_entry = make_config_entry(
        data={
            **_make_basic_carp_input(),
            CONF_ENTRY_TYPE: entry_type,
            CONF_FIRMWARE_VERSION: "26.1.11",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)

    result = await flow.async_step_reconfigure(user_input=_make_basic_carp_input())

    assert result["errors"] == {"base": "below_min_firmware"}
    assert result["description_placeholders"] is not None
    assert result["description_placeholders"]["firmware"] == "0.1.0"


@pytest.mark.asyncio
async def test_reconfigure_carp_returns_form_on_validation_error(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure validation errors should return form and not update.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        data={
            CONF_URL: "https://x",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(return_value={"base": "invalid_host"})
    abort_match = MagicMock(return_value={"type": "abort", "reason": "already_configured"})
    update_and_abort = MagicMock()

    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result["type"] == "form"
    assert result["step_id"] == "reconfigure"
    assert result["errors"] == {"base": "invalid_host"}
    abort_match.assert_not_called()
    update_and_abort.assert_not_called()


@pytest.mark.asyncio
async def test_reconfigure_carp_skips_duplicate_check_when_url_unchanged(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure should skip URL duplicate checks when the URL is unchanged.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        entry_id="carp-entry",
        data={
            CONF_URL: "https://carp-router.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_NAME: "Router CARP VIP",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(
        side_effect=lambda **kwargs: kwargs["user_input"].update(
            {CONF_URL: "https://carp-router.example"}
        )
    )
    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    abort_match = MagicMock(return_value={"type": "abort", "reason": "already_configured"})
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    update_and_abort = MagicMock(return_value={"type": "abort", "reason": "reconfigure_successful"})
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "https://carp-router.example/",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    validate.assert_awaited_once()
    abort_match.assert_not_called()
    update_and_abort.assert_called_once_with(
        entry=config_entry,
        title="Router CARP VIP",
        data={
            CONF_URL: "https://carp-router.example",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_NAME: "Router CARP VIP",
        },
    )


@pytest.mark.asyncio
async def test_reconfigure_carp_aborts_on_normalized_duplicate_url(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure should reject a normalized URL used by another entry.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        entry_id="carp-entry",
        data={
            CONF_URL: "https://old.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(
        side_effect=lambda **kwargs: kwargs["user_input"].update(
            {CONF_URL: "https://carp-router.example"}
        )
    )
    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    abort_match = MagicMock(side_effect=AbortFlow("already_configured"))
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    update_and_abort = MagicMock()
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    with pytest.raises(AbortFlow, match="already_configured"):
        await flow.async_step_reconfigure(
            user_input={
                CONF_URL: "https://carp-router.example/",
                CONF_USERNAME: "admin",
                CONF_PASSWORD: "secret",
                CONF_VERIFY_SSL: True,
            }
        )

    abort_match.assert_called_once_with({CONF_URL: "https://carp-router.example"})
    update_and_abort.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored_url", "normalized_url"),
    [
        ("https://router.example:443", "https://router.example"),
        ("http://router.example:80", "http://router.example"),
    ],
)
async def test_reconfigure_carp_aborts_on_legacy_default_port_duplicate(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    stored_url: str,
    normalized_url: str,
) -> None:
    """CARP reconfigure should reject another canonical legacy URL duplicate.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        stored_url (str): URL currently stored on the configuration entry.
        normalized_url (str): Canonical URL expected in stored configuration.
    """
    config_entry = make_config_entry(
        entry_id="carp-entry",
        data={
            CONF_URL: "https://old.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_NAME: "Router CARP VIP",
        },
        options={},
    )
    duplicate_entry = make_config_entry(
        data={
            CONF_URL: stored_url,
            CONF_USERNAME: "other-user",
            CONF_PASSWORD: "other-password",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[config_entry, duplicate_entry])
    monkeypatch.setattr(cf_mod, "validate_input", AsyncMock(return_value={}))
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    abort_match = MagicMock()
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    update_and_abort = MagicMock()
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_NAME: "Router CARP VIP",
            CONF_URL: normalized_url,
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result["type"] == "abort"
    assert result["reason"] == "already_configured"
    abort_match.assert_not_called()
    update_and_abort.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored_url", "normalized_url"),
    [
        ("https://router.example:443", "https://router.example"),
        ("http://router.example:80", "http://router.example"),
    ],
)
async def test_reconfigure_carp_ignores_own_legacy_default_port_url(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    stored_url: str,
    normalized_url: str,
) -> None:
    """CARP reconfigure should not treat its canonical legacy URL as a duplicate.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        stored_url (str): URL currently stored on the configuration entry.
        normalized_url (str): Canonical URL expected in stored configuration.
    """
    config_entry = make_config_entry(
        entry_id="carp-entry",
        data={
            CONF_URL: stored_url,
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_NAME: "Router CARP VIP",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    flow.hass.config_entries = MagicMock()
    flow.hass.config_entries.async_entries = MagicMock(return_value=[config_entry])
    monkeypatch.setattr(cf_mod, "validate_input", AsyncMock(return_value={}))
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    abort_match = MagicMock()
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    update_and_abort = MagicMock(return_value={"type": "abort", "reason": "reconfigure_successful"})
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_NAME: "Router CARP VIP",
            CONF_URL: normalized_url,
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    abort_match.assert_called_once_with({CONF_URL: normalized_url})
    update_and_abort.assert_called_once()


@pytest.mark.asyncio
async def test_reconfigure_carp_preserves_self_url_when_no_duplicate(
    monkeypatch: pytest.MonkeyPatch, make_config_entry: Callable[..., MockConfigEntry]
) -> None:
    """CARP reconfigure should keep its own normalized URL when no other entry matches.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
    """
    config_entry = make_config_entry(
        entry_id="carp-entry",
        data={
            CONF_URL: "https://old.example",
            CONF_USERNAME: "u",
            CONF_PASSWORD: "p",
            CONF_ENTRY_TYPE: ENTRY_TYPE_CARP,
            CONF_NAME: "Router CARP VIP",
        },
        options={},
    )
    flow = cf_mod.OPNsenseConfigFlow()
    flow.hass = MagicMock()
    validate = AsyncMock(
        side_effect=lambda **kwargs: kwargs["user_input"].update(
            {CONF_URL: "https://carp-router.example"}
        )
    )
    monkeypatch.setattr(cf_mod, "validate_input", validate)
    object.__setattr__(flow, "_get_reconfigure_entry", lambda: config_entry)
    abort_match = MagicMock(return_value=None)
    object.__setattr__(flow, "_async_abort_entries_match", abort_match)
    update_and_abort = MagicMock(return_value={"type": "abort", "reason": "reconfigure_successful"})
    object.__setattr__(flow, "async_update_and_abort", update_and_abort)

    result = await flow.async_step_reconfigure(
        user_input={
            CONF_URL: "https://carp-router.example/",
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
            CONF_VERIFY_SSL: True,
        }
    )

    assert result == {"type": "abort", "reason": "reconfigure_successful"}
    abort_match.assert_called_once_with({CONF_URL: "https://carp-router.example"})
    update_and_abort.assert_called_once()


@pytest.mark.asyncio
async def test_validate_input_granular_sync_uses_native_validation_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Granular sync flow should validate firmware without removed backend checks.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
    """

    class FakeClient:
        """Client stub that asserts removed backend checks are not called."""

        def __init__(self, firmware_version: str) -> None:
            """Initialize the fake client with a known firmware version.

            Args:
                firmware_version (str): Firmware version exposed by the fake client.
            """
            self.firmware_version = firmware_version
            self.is_plugin_installed = AsyncMock(
                side_effect=AssertionError("legacy plugin check called")
            )
            self.set_use_snake_case = AsyncMock(
                side_effect=AssertionError("snake-case backend selection called")
            )
            self.validate = AsyncMock()
            self.async_close = AsyncMock()

        async def get_host_firmware_version(self) -> str:
            """Return the fake firmware version.

            Returns:
                str: Synthetic identifier, URL, or text exposed by the test double.
            """
            return self.firmware_version

        async def get_system_info(self) -> dict[str, str]:
            """Return static system metadata for validation.

            Returns:
                dict[str, str]: Synthetic string-valued API record.
            """
            return {"name": "OPNsense"}

        async def get_device_unique_id(
            self, _expected_id: str | None = None, **_kwargs: Any
        ) -> str:
            """Return a stable device unique id.

            Returns:
                str: Synthetic identifier, URL, or text exposed by the test double.

            Args:
                _expected_id (str | None): Device identifier expected by the callback.
                _kwargs (Any): Additional keyword arguments accepted by the test double.
            """
            return "dev-01"

    client = FakeClient("25.1")
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    user_input = {
        CONF_URL: "https://host.example",
        CONF_USERNAME: "user",
        CONF_PASSWORD: "pass",
        CONF_GRANULAR_SYNC_OPTIONS: True,
        CONF_SYNC_FIREWALL_AND_NAT: True,
    }
    errors: dict[str, Any] = {}

    res = await cf_mod.validate_input(
        hass=MagicMock(),
        user_input=user_input,
        errors=errors,
    )

    assert res == {}
    assert user_input[CONF_FIRMWARE_VERSION] == "25.1"
    client.validate.assert_awaited_once()
    client.is_plugin_installed.assert_not_awaited()
    client.set_use_snake_case.assert_not_awaited()
    client.async_close.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored_options", "expected"),
    [
        ({}, False),
        ({CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES: True}, True),
        ({CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES: False}, False),
    ],
    ids=["unset", "enabled", "disabled"],
)
async def test_device_tracker_picker_honours_resolve_hostnames_option(
    monkeypatch: pytest.MonkeyPatch,
    make_config_entry: Callable[..., MockConfigEntry],
    fake_client: Any,
    stored_options: dict[str, Any],
    expected: bool,
) -> None:
    """The selected-device picker should resolve hostnames only when the option is enabled.

    Args:
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace client construction.
        make_config_entry (Callable[..., MockConfigEntry]): Fixture that creates a mock configuration entry.
        fake_client (Any): Factory for a fake OPNsense client.
        stored_options (dict[str, Any]): Options stored on the config entry before the step runs.
        expected (bool): Resolution flag the ARP lookup should receive.
    """
    cfg = make_config_entry(
        data={CONF_URL: "https://x", CONF_USERNAME: "u", CONF_PASSWORD: "p"},
        options=stored_options,
    )
    client = fake_client()()
    client.get_arp_entries = AsyncMock(return_value=arp_ndp_table())
    client.get_ndp_entries = AsyncMock(return_value=arp_ndp_table())
    monkeypatch.setattr(cf_mod, "create_opnsense_client", lambda **_kwargs: client)

    await _make_device_tracker_options_flow(cfg).async_step_device_tracker()

    client.get_arp_entries.assert_awaited_once_with(resolve_hostnames=expected)


@requires_conditional_fields
@pytest.mark.usefixtures("enable_custom_integrations")
@pytest.mark.parametrize("granular_sync", [True, False])
async def test_device_setup_selects_granular_sync_in_same_form(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, granular_sync: bool
) -> None:
    """Initial setup should save the categories from one form only when Granular Sync is on.

    Args:
        hass (HomeAssistant): Home Assistant instance running the config flow.
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        granular_sync (bool): Whether Granular Sync is enabled in the submitted form.
    """
    client = _CarpFlowClient()
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    monkeypatch.setattr(
        "custom_components.opnsense.async_setup_entry", AsyncMock(return_value=True)
    )

    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "device"}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            **_make_basic_device_input(),
            CONF_GRANULAR_SYNC_OPTIONS: granular_sync,
            cf_mod.GRANULAR_SYNC_SECTION: {CONF_SYNC_SMART: False},
        },
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    saved = {item: result["data"][item] for item in GRANULAR_SYNC_ITEMS if item in result["data"]}
    assert saved == (
        {**dict.fromkeys(GRANULAR_SYNC_ITEMS, True), CONF_SYNC_SMART: False}
        if granular_sync
        else {}
    )


@requires_conditional_fields
@pytest.mark.usefixtures("enable_custom_integrations")
@pytest.mark.parametrize("granular_sync", [True, False])
async def test_options_select_granular_sync_in_same_form(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, granular_sync: bool
) -> None:
    """Options should prefill, validate, and save the categories from the first form.

    Args:
        hass (HomeAssistant): Home Assistant instance running the options flow.
        monkeypatch (pytest.MonkeyPatch): pytest fixture used to replace dependencies.
        granular_sync (bool): Whether Granular Sync stays enabled in the submitted form.
    """
    client = _CarpFlowClient(
        validate_error=aiopnsense_exceptions.OPNsenseConnectionError("offline")
    )
    patch_opnsense_client(monkeypatch, cf_mod, lambda **_kwargs: client)
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=cf_mod.OPNsenseConfigFlow.VERSION,
        unique_id="dev-id",
        data={
            **_make_basic_device_input(),
            CONF_DEVICE_UNIQUE_ID: "dev-id",
            CONF_GRANULAR_SYNC_OPTIONS: True,
            **dict.fromkeys(GRANULAR_SYNC_ITEMS, True),
            CONF_SYNC_SMART: False,
        },
    )
    entry.add_to_hass(hass)
    monkeypatch.setattr(cf_mod, "_get_dt_entries", AsyncMock(return_value={}))
    user_input = {
        CONF_DEVICE_TRACKING_MODE: DEVICE_TRACKING_MODE_SELECTED,
        CONF_GRANULAR_SYNC_OPTIONS: granular_sync,
        cf_mod.GRANULAR_SYNC_SECTION: {CONF_SYNC_TELEMETRY: False},
    }

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["data_schema"] is not None
    section = next(
        key for key in result["data_schema"].schema if key == cf_mod.GRANULAR_SYNC_SECTION
    )
    assert section.visible == {"field": CONF_GRANULAR_SYNC_OPTIONS, "value": True}
    result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)
    if granular_sync:
        # A failed connection check keeps the user on the same form and saves nothing.
        assert result["type"] is FlowResultType.FORM
        assert result["step_id"] == "init"
        assert result["errors"] == {"base": "cannot_connect"}
        assert entry.data[CONF_SYNC_TELEMETRY] is True
        client.validate.side_effect = None
        result = await hass.config_entries.options.async_configure(result["flow_id"], user_input)

    assert result["step_id"] == "device_tracker"
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    saved = {item: entry.data[item] for item in GRANULAR_SYNC_ITEMS if item in entry.data}
    assert saved == (
        {
            **dict.fromkeys(GRANULAR_SYNC_ITEMS, True),
            CONF_SYNC_SMART: False,
            CONF_SYNC_TELEMETRY: False,
        }
        if granular_sync
        else {}
    )
    assert cf_mod.GRANULAR_SYNC_SECTION not in entry.data
    assert not {cf_mod.GRANULAR_SYNC_SECTION, *GRANULAR_SYNC_ITEMS} & set(entry.options)
