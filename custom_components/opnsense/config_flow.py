"""Config flow for OPNsense integration."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping, MutableMapping
import ipaddress
import logging
import re
from typing import Any
from urllib.parse import quote_plus, urlparse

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
from homeassistant import data_entry_flow
from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.const import (
    CONF_NAME,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
import voluptuous as vol

from .const import (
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
    DEFAULT_DEVICE_TRACKER_CONSIDER_HOME,
    DEFAULT_DEVICE_TRACKER_ENABLED,
    DEFAULT_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
    DEFAULT_DEVICE_TRACKER_SCAN_INTERVAL,
    DEFAULT_GRANULAR_SYNC_OPTIONS,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SYNC_OPTION_VALUE,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
    ENTRY_TYPE_CARP,
    ENTRY_TYPE_DEVICE,
    GRANULAR_SYNC_ITEMS,
    TRACKED_MACS,
)
from .helpers import (
    create_opnsense_client,
    is_carp_entry,
    is_usable_carp_vip,
    normalize_mac_address,
)

_LOGGER: logging.Logger = logging.getLogger(__name__)

DeviceEntries = dict[str, str]

CONFIG_FLOW_DOCUMENTATION_URL = "https://github.com/travisghansen/hass-opnsense"
USER_MENU_OPTIONS = {
    "device": "Firewall entry",
    "carp": "CARP VIP entry",
}


class OPNsenseCarpNotConfiguredError(OPNsenseError):
    """Raised when an endpoint has no usable CARP VIP rows."""


class OPNsenseCarpResponderUnavailableError(OPNsenseError):
    """Signal missing or invalid active CARP responder metadata.

    This error distinguishes responder discovery failures from empty or invalid
    CARP VIP inventories.
    """


# Home Assistant 2026.11+ can show form fields based on the values of other fields. Older
# supported releases ask for the Granular Sync categories in a separate step instead. Remove
# the constant and both ``async_step_granular_sync`` steps once the minimum is 2026.11+.
SUPPORTS_CONDITIONAL_FIELDS: bool = hasattr(data_entry_flow, "Optional")
GRANULAR_SYNC_SECTION = "granular_sync"

CONF_DEVICE_TRACKING_MODE = "device_tracking_mode"
DEVICE_TRACKING_MODE_DISABLED = "disabled"
DEVICE_TRACKING_MODE_ALL = "all_detected"
DEVICE_TRACKING_MODE_SELECTED = "selected_only"
CONNECTION_ERROR_KEYS: tuple[tuple[type[OPNsenseError], str], ...] = (
    (OPNsenseSSLError, "cannot_connect_ssl"),
    (OPNsenseInvalidAuth, "invalid_auth"),
    (OPNsensePrivilegeMissing, "privilege_missing"),
    (OPNsenseTimeoutError, "connect_timeout"),
    (OPNsenseConnectionError, "cannot_connect"),
)
OPTIONS_INIT_NUMBER_BOUNDS: dict[str, tuple[int, int]] = {
    CONF_SCAN_INTERVAL: (10, 300),
    CONF_DEVICE_TRACKER_SCAN_INTERVAL: (30, 300),
    CONF_DEVICE_TRACKER_CONSIDER_HOME: (0, 3600),
}


def _get_device_tracking_mode(
    device_tracker_enabled: bool, selected_devices: Iterable[str] | None
) -> str:
    """Return the UI tracking mode for the current options.

    Args:
        device_tracker_enabled (bool): Whether device tracker is enabled in options.
        selected_devices (Iterable[str] | None): Persisted tracked MAC addresses from the config
            entry options.

    Returns:
        str: The UI mode matching the stored options.
    """
    if not device_tracker_enabled:
        return DEVICE_TRACKING_MODE_DISABLED
    return DEVICE_TRACKING_MODE_SELECTED if selected_devices else DEVICE_TRACKING_MODE_ALL


def _resolve_device_tracking_mode(
    options: Mapping[str, Any], user_input: Mapping[str, Any] | None = None
) -> str:
    """Resolve the UI tracking mode from submitted or stored options.

    Args:
        options (Mapping[str, Any]): Persisted or in-progress options mapping.
        user_input (Mapping[str, Any] | None): Optional submitted form values that may include the
            transient UI mode.

    Returns:
        str: Selected UI tracking mode.
    """
    if user_input and CONF_DEVICE_TRACKING_MODE in user_input:
        return str(user_input[CONF_DEVICE_TRACKING_MODE])
    if CONF_DEVICE_TRACKING_MODE in options:
        return str(options[CONF_DEVICE_TRACKING_MODE])
    return _get_device_tracking_mode(
        bool(options.get(CONF_DEVICE_TRACKER_ENABLED, DEFAULT_DEVICE_TRACKER_ENABLED)),
        _merge_selected_devices(options.get(CONF_DEVICES, [])),
    )


def _parse_manual_devices(manual_devices: str | None) -> list[str]:
    """Parse manually entered MAC addresses from the options form.

    Args:
        manual_devices (str | None): Comma- or newline-separated MAC address input.

    Returns:
        list[str]: Valid normalized MAC addresses in input order.
    """
    if not isinstance(manual_devices, str):
        return []

    macs: list[str] = []
    for item in re.split(r"[\n,]+", manual_devices):
        normalized = normalize_mac_address(item)
        if normalized:
            macs.append(normalized)
    return macs


def _merge_selected_devices(*device_groups: Iterable[str]) -> list[str]:
    """Merge MAC addresses while preserving order and removing duplicates.

    Args:
        device_groups (Iterable[str]): Device-group collections to merge into the selected-device
            set.

    Returns:
        list[str]: Unique MAC addresses in first-seen order.
    """
    ordered_devices: OrderedDict[str, None] = OrderedDict()
    for group in device_groups:
        for item in group:
            normalized = normalize_mac_address(item) if isinstance(item, str) else None
            if normalized:
                ordered_devices.setdefault(normalized, None)
    return list(ordered_devices)


def _apply_device_tracking_mode(options: MutableMapping[str, Any], tracking_mode: str) -> None:
    """Apply UI tracking mode to persisted options.

    Args:
        options (MutableMapping[str, Any]): Options mapping to update.
        tracking_mode (str): Selected UI tracking mode.

    Returns:
        None: This function mutates ``options`` in place.
    """
    options[CONF_DEVICE_TRACKER_ENABLED] = tracking_mode != DEVICE_TRACKING_MODE_DISABLED
    if tracking_mode == DEVICE_TRACKING_MODE_ALL:
        options[CONF_DEVICES] = []


def _normalize_int_option(value: Any, minimum: int, maximum: int) -> int:
    """Convert an option value to an integer within a bounded range.

    Args:
        value (Any): Raw option value from storage or form submission.
        minimum (int): Inclusive lower bound.
        maximum (int): Inclusive upper bound.

    Returns:
        int: Value coerced to ``int`` and clamped to the requested bounds.
    """
    try:
        coerced = int(value)
    except TypeError, ValueError:
        coerced = minimum
    return max(minimum, min(maximum, coerced))


def _build_selected_device_entries(selected_devices: Iterable[str]) -> DeviceEntries:
    """Build selector entries from currently configured devices.

    Args:
        selected_devices (Iterable[str]): Persisted tracked MAC addresses from the options entry.

    Returns:
        DeviceEntries: Mapping of normalized MAC addresses to fallback labels.
    """
    entries: DeviceEntries = {}
    for device in selected_devices:
        normalized = normalize_mac_address(str(device))
        if not normalized:
            continue
        entries[normalized] = f"Not currently detected [{normalized}]"
    return entries


def _format_detected_device_label(
    mac: str,
    ip_addresses: Iterable[str],
    hostname: str | None,
    manufacturer: str | None,
) -> str:
    """Format a device label from the metadata of one or more neighbor-table entries.

    Args:
        mac (str): Selector MAC address.
        ip_addresses (Iterable[str]): All known addresses for the MAC.
        hostname (str | None): Preferred hostname, if any entry supplies one.
        manufacturer (str | None): Preferred manufacturer, if any entry supplies one.

    Returns:
        str: Human-readable device label for the options form.
    """
    addresses = list(dict.fromkeys(ip_addresses))
    ip: str = addresses[0] if addresses else ""
    hostname = (hostname or "").strip()
    manufacturer = (manufacturer or "").strip()

    label_parts: list[str] = []
    if hostname:
        label_parts.append(hostname)
    elif ip:
        label_parts.append(ip)
    else:
        label_parts.append(mac)

    details: list[str] = []
    details.extend(address for address in addresses if address != label_parts[0])
    if manufacturer:
        details.append(manufacturer)

    details.append(mac)
    return f"{label_parts[0]} [{' | '.join(details)}]"


def _device_entry_sort_key(
    mac: str, label: str, ip_by_mac: Mapping[str, str | list[str]]
) -> tuple[int, tuple[int, int] | str]:
    """Return the sort key for device selector entries.

    Args:
        mac (str): MAC address for the selector option.
        label (str): User-facing selector label.
        ip_by_mac (Mapping[str, str | list[str]]): Detected IP addresses keyed by MAC address.

    Returns:
        tuple[int, tuple[int, int] | str]: Key used to sort fallback labels first and
            detected devices by IP.
    """
    if label.startswith("Not currently detected"):
        return (0, label)

    ip_value = ip_by_mac.get(mac, "")
    if isinstance(ip_value, list):
        ip_value = ip_value[0] if ip_value else ""
    if is_ip_address(ip_value):
        ip_addr = ipaddress.ip_address(ip_value)
        return (1, (ip_addr.version, int(ip_addr)))
    return (2, label)


def is_ip_address(value: str) -> bool:
    """Validate whether a string contains an IPv4 or IPv6 address.

    Args:
        value (str): Candidate IP address string.

    Returns:
        bool: `True` when `value` parses as a valid IP address.
    """
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    else:
        return True


def cleanse_sensitive_data(message: str, secrets: list | None = None) -> str:
    """Redact secret values from a log message.

    Args:
        message (str): Message text that may include credentials.
        secrets (list | None): Secret values to replace, including raw and URL-encoded forms.

    Returns:
        str: Message with matching secrets replaced by `[redacted]`.
    """
    secrets = secrets or []
    for secret in secrets:
        if secret is not None:
            message = message.replace(secret, "[redacted]")
            message = message.replace(quote_plus(secret), "[redacted]")
    return message


async def validate_input(
    hass: HomeAssistant,
    user_input: MutableMapping[str, Any],
    errors: dict[str, Any],
    expected_id: str | None = None,
    *,
    carp: bool = False,
) -> dict[str, Any]:
    """Validate user input and map failures to config-flow error keys.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        user_input (MutableMapping[str, Any]): Input payload being validated for this flow step.
        errors (dict[str, Any]): Mutable error mapping populated by this validator.
        expected_id (str | None): Expected device unique ID for reconfigure and options validation.
        carp (bool): Validate CARP VIP-specific client details instead of standard details.

    Returns:
        dict[str, Any]: Updated error mapping suitable for form rendering.

    Raises:
        OPNsenseError: If an OPNsense validation error cannot be mapped to a form error.
    """
    try:
        if carp:
            await _validate_carp_client_details(hass=hass, user_input=user_input)
        else:
            await _validate_client_details(
                hass=hass, user_input=user_input, expected_id=expected_id
            )
    except OPNsenseError as err:
        validation_error = _get_validation_error_details(error=err, user_input=user_input)
        if validation_error is None:
            raise
        error_key, log_message = validation_error
        _record_validation_error(errors=errors, key=error_key, message=log_message)
    return errors


def _get_validation_error_details(
    error: OPNsenseError,
    user_input: Mapping[str, Any],
) -> tuple[str, str] | None:
    """Return config-flow error details for a validation exception.

    Args:
        error (OPNsenseError): Validation exception raised while validating the input.
        user_input (Mapping[str, Any]): User input containing optional secrets for log redaction.

    Returns:
        tuple[str, str] | None: Error key and log message when mapped, otherwise ``None``.
    """
    if isinstance(error, OPNsenseBelowMinFirmware):
        return (
            "below_min_firmware",
            (
                f"OPNsense Firmware of {user_input.get(CONF_FIRMWARE_VERSION)} is below the "
                f"minimum supported version of {OPNsenseClient.get_firmware_requirements().minimum}"
            ),
        )
    if isinstance(error, OPNsenseUnknownFirmware):
        return (
            "unknown_firmware",
            "Unable to get OPNsense Firmware version",
        )
    if isinstance(error, OPNsenseCarpResponderUnavailableError):
        return (
            "carp_responder_unavailable",
            "Unable to determine the active CARP responder",
        )
    if isinstance(error, OPNsenseCarpNotConfiguredError):
        return ("carp_not_configured", "No CARP VIPs were returned")
    if isinstance(error, OPNsenseMissingDeviceUniqueID):
        return (
            "missing_device_unique_id",
            f"Missing Device Unique ID Error. {type(error).__name__}: {error}",
        )
    if isinstance(error, OPNsenseInvalidURL):
        return (
            "invalid_url_format",
            f"Invalid URL Error. {type(error).__name__}: {error}",
        )

    for error_type, error_key in CONNECTION_ERROR_KEYS:
        if isinstance(error, error_type):
            return (
                error_key,
                cleanse_sensitive_data(
                    f"aiopnsense Error. {type(error).__name__}: {error}",
                    [user_input.get(CONF_USERNAME), user_input.get(CONF_PASSWORD)],
                ),
            )

    return None


def _normalize_url(url: str) -> str:
    """Normalize and validate an OPNsense base URL.

    Returns:
        str: Canonical OPNsense URL without a trailing slash.

    Args:
        url (str): OPNsense base URL to normalize.

    Raises:
        OPNsenseInvalidURL: If the URL has no host or contains an invalid port.
    """
    fix_url = url.strip()
    if "://" not in fix_url:
        fix_url = "https://" + fix_url
    url_parts = urlparse(fix_url)

    if not url_parts.netloc:
        raise OPNsenseInvalidURL

    host = url_parts.hostname
    if host is None:
        raise OPNsenseInvalidURL

    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = url_parts.port
    except ValueError as err:
        raise OPNsenseInvalidURL from err

    default_port = {"http": 80, "https": 443}.get(url_parts.scheme)
    if port and port != default_port:
        host = f"{host}:{port}"

    return f"{url_parts.scheme}://{host}"


def _clean_and_parse_url(user_input: MutableMapping[str, Any]) -> None:
    """Normalize and validate the configured OPNsense base URL.

    Args:
        user_input (MutableMapping[str, Any]): Config-flow values submitted by the user.
    """
    user_input[CONF_URL] = _normalize_url(user_input.get(CONF_URL, ""))
    _LOGGER.debug("[config_flow] Cleaned URL: %s", user_input[CONF_URL])


async def _validate_client_details(
    hass: HomeAssistant,
    user_input: MutableMapping[str, Any],
    expected_id: str | None = None,
) -> None:
    """Validate and enrich OPNsense client details from a flow submission.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        user_input (MutableMapping[str, Any]): Mutable user input mapping to validate and enrich.
        expected_id (str | None): Expected device unique ID for reconfigure/options validation.

    Raises:
        OPNsenseBelowMinFirmware: Firmware is below the minimum supported version.
        OPNsenseMissingDeviceUniqueID: Backend did not return a device unique ID.
    """
    _clean_and_parse_url(user_input)

    client = create_opnsense_client(
        hass=hass,
        url=user_input[CONF_URL],
        username=user_input[CONF_USERNAME],
        password=user_input[CONF_PASSWORD],
        verify_ssl=user_input.get(CONF_VERIFY_SSL),
        throw_errors=True,
    )
    try:
        try:
            await client.validate()
        except OPNsenseBelowMinFirmware:
            # Report the rejected version, not one stored by an earlier validation.
            user_input[CONF_FIRMWARE_VERSION] = await client.get_host_firmware_version()
            raise

        user_input[CONF_FIRMWARE_VERSION] = await client.get_host_firmware_version()
        _LOGGER.debug("[handle_user_input] Firmware Version: %s", user_input[CONF_FIRMWARE_VERSION])

        system_info: dict[str, Any] = await client.get_system_info()
        _LOGGER.debug("[handle_user_input] system_info: %s", system_info)

        if not user_input.get(CONF_NAME):
            user_input[CONF_NAME] = system_info.get("name") or "OPNsense"

        user_input[CONF_DEVICE_UNIQUE_ID] = await client.get_device_unique_id(
            expected_id=expected_id
        )
        _LOGGER.debug("[handle_user_input] Device Unique ID: %s", user_input[CONF_DEVICE_UNIQUE_ID])

        if not user_input.get(CONF_DEVICE_UNIQUE_ID):
            raise OPNsenseMissingDeviceUniqueID("OPNsense device unique ID is unavailable")
    finally:
        await client.async_close()


async def _validate_carp_client_details(
    hass: HomeAssistant,
    user_input: MutableMapping[str, Any],
) -> None:
    """Validate and enrich a CARP VIP flow submission without a device-ID probe.

    Args:
        hass (HomeAssistant): Home Assistant instance used to create the OPNsense client.
        user_input (MutableMapping[str, Any]): Mutable flow payload updated with normalized and
            discovered values.

    Raises:
        OPNsenseBelowMinFirmware: Firmware is below the minimum supported version.
        OPNsenseCarpNotConfiguredError: If the router has no usable CARP VIPs.
        OPNsenseCarpResponderUnavailableError: If responder information is unavailable.
    """
    _clean_and_parse_url(user_input)

    client = create_opnsense_client(
        hass=hass,
        url=user_input[CONF_URL],
        username=user_input[CONF_USERNAME],
        password=user_input[CONF_PASSWORD],
        verify_ssl=user_input.get(CONF_VERIFY_SSL),
        throw_errors=True,
    )
    try:
        try:
            await client.validate(require_device_id=False)
        except OPNsenseBelowMinFirmware:
            # Report the rejected version, not one stored by an earlier validation.
            user_input[CONF_FIRMWARE_VERSION] = await client.get_host_firmware_version()
            raise
        firmware = await client.get_host_firmware_version()
        user_input[CONF_FIRMWARE_VERSION] = firmware

        system_info = await client.get_system_info()
        if not isinstance(system_info, Mapping):
            raise OPNsenseCarpResponderUnavailableError("CARP responder information is unavailable")
        responder_name = system_info.get("name")
        if not isinstance(responder_name, str) or not responder_name.strip():
            raise OPNsenseCarpResponderUnavailableError("CARP responder name is unavailable")
        responder_name = responder_name.strip()

        carp = await client.get_carp()
        carp_interfaces = carp.get("interfaces") if isinstance(carp, Mapping) else None
        if not isinstance(carp_interfaces, list) or not any(
            is_usable_carp_vip(interface) for interface in carp_interfaces
        ):
            raise OPNsenseCarpNotConfiguredError("No CARP VIPs were returned")

        if not user_input.get(CONF_NAME):
            user_input[CONF_NAME] = f"{responder_name} CARP VIP"

        user_input[CONF_ENTRY_TYPE] = ENTRY_TYPE_CARP
        user_input.pop(CONF_DEVICE_UNIQUE_ID, None)
        user_input.pop(CONF_GRANULAR_SYNC_OPTIONS, None)
    finally:
        await client.async_close()


def _record_validation_error(errors: MutableMapping[str, Any], key: str, message: str) -> None:
    """Log an error and set the form-level `base` error key.

    Args:
        errors (MutableMapping[str, Any]): Mutable errors mapping for the current flow step.
        key (str): Translation key to store in `errors["base"]`.
        message (str): Log message describing the validation failure.
    """
    _LOGGER.error(message)
    errors["base"] = key


def _build_granular_sync_section(values: Mapping[str, Any]) -> dict[Any, Any]:
    """Build the Granular Sync section shown while Granular Sync is enabled in the same form.

    Args:
        values (Mapping[str, Any]): Stored or submitted values used to prefill the categories.

    Returns:
        dict[Any, Any]: Schema field for the section, or no field when Home Assistant cannot show
            it conditionally.
    """
    if not SUPPORTS_CONDITIONAL_FIELDS:
        return {}
    return {
        data_entry_flow.Optional(
            GRANULAR_SYNC_SECTION,
            visible={"field": CONF_GRANULAR_SYNC_OPTIONS, "value": True},
        ): data_entry_flow.section(_build_granular_sync_schema(values))
    }


def _build_user_input_schema(
    user_input: Mapping[str, Any] | None,
    stored_values: Mapping[str, Any] | None = None,
    reconf: bool = False,
) -> vol.Schema:
    """Build user input schema.

    Args:
        user_input (Mapping[str, Any] | None): Values submitted for the current configuration or
            options flow step.
        stored_values (Mapping[str, Any] | None): Stored config-entry values used to prefill the
            form.
        reconf (bool): Whether the schema is being built for the reconfigure flow instead of initial
            setup.

    Returns:
        vol.Schema: Form schema for the base connection step.
    """
    defaults = {
        CONF_URL: "https://",
        CONF_VERIFY_SSL: DEFAULT_VERIFY_SSL,
        CONF_USERNAME: "",
        CONF_PASSWORD: "",
        CONF_NAME: "",
        CONF_GRANULAR_SYNC_OPTIONS: DEFAULT_GRANULAR_SYNC_OPTIONS,
        **(stored_values or {}),
        **(user_input or {}),
    }

    schema_fields: dict[Any, Any] = {
        vol.Required(CONF_URL, default=defaults[CONF_URL]): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
        ),
        vol.Optional(CONF_VERIFY_SSL, default=defaults[CONF_VERIFY_SSL]): bool,
        vol.Required(CONF_USERNAME, default=defaults[CONF_USERNAME]): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
        ),
        vol.Required(CONF_PASSWORD, default=defaults[CONF_PASSWORD]): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
        ),
    }
    if not reconf:
        schema_fields.update(
            {
                vol.Optional(CONF_NAME, default=defaults[CONF_NAME]): selector.TextSelector(
                    selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
                ),
                vol.Required(
                    CONF_GRANULAR_SYNC_OPTIONS,
                    default=defaults[CONF_GRANULAR_SYNC_OPTIONS],
                ): selector.BooleanSelector(selector.BooleanSelectorConfig()),
            }
        )
        schema_fields.update(_build_granular_sync_section(defaults))
    return vol.Schema(schema_fields)


def _build_carp_input_schema(
    user_input: Mapping[str, Any] | None,
    stored_values: Mapping[str, Any] | None = None,
) -> vol.Schema:
    """Build the CARP-only user input schema.

    Args:
        user_input (Mapping[str, Any] | None): Values submitted for the current configuration or
            options flow step.
        stored_values (Mapping[str, Any] | None): Stored config-entry values used to prefill the
            form.

    Returns:
        vol.Schema: Form schema for a CARP flow connection step.
    """
    defaults = {
        CONF_URL: "https://",
        CONF_VERIFY_SSL: DEFAULT_VERIFY_SSL,
        CONF_USERNAME: "",
        CONF_PASSWORD: "",
        CONF_NAME: "",
        **(stored_values or {}),
        **(user_input or {}),
    }

    return vol.Schema(
        {
            vol.Required(CONF_URL, default=defaults[CONF_URL]): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
            ),
            vol.Optional(CONF_VERIFY_SSL, default=defaults[CONF_VERIFY_SSL]): bool,
            vol.Required(CONF_USERNAME, default=defaults[CONF_USERNAME]): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
            ),
            vol.Required(CONF_PASSWORD, default=defaults[CONF_PASSWORD]): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
            ),
            vol.Optional(CONF_NAME, default=defaults[CONF_NAME]): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT)
            ),
        }
    )


def _build_carp_options_schema(
    user_input: Mapping[str, Any] | None,
    stored_options: Mapping[str, Any] | None,
) -> vol.Schema:
    """Build the scan-interval-only options schema for a CARP VIP entry.

    Args:
        user_input (Mapping[str, Any] | None): Values submitted for the current options-flow step.
        stored_options (Mapping[str, Any] | None): Existing config-entry options used to prefill the
            form.

    Returns:
        vol.Schema: Options schema containing the CARP scan interval selector.
    """
    defaults = {
        CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL,
        **(stored_options or {}),
        **(user_input or {}),
    }
    scan_interval = _normalize_int_option(defaults[CONF_SCAN_INTERVAL], 10, 300)

    return vol.Schema(
        {
            vol.Optional(CONF_SCAN_INTERVAL, default=scan_interval): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=10,
                    max=300,
                    step=1,
                    unit_of_measurement="seconds",
                )
            )
        }
    )


def _build_granular_sync_schema(
    user_input: Mapping[str, Any] | None,
    stored_values: Mapping[str, Any] | None = None,
) -> vol.Schema:
    """Build granular sync schema.

    Args:
        user_input (Mapping[str, Any] | None): Values submitted for the current configuration or
            options flow step.
        stored_values (Mapping[str, Any] | None): Stored sync option values used to prefill the
            granular sync form.

    Returns:
        vol.Schema: Form schema containing all granular sync toggles.
    """
    defaults = dict.fromkeys(GRANULAR_SYNC_ITEMS, DEFAULT_SYNC_OPTION_VALUE) | {
        **(stored_values or {}),
        **(user_input or {}),
    }

    return vol.Schema(
        {
            vol.Optional(
                conf,
                default=defaults[conf],
            ): selector.BooleanSelector(selector.BooleanSelectorConfig())
            for conf in GRANULAR_SYNC_ITEMS
        }
    )


def _build_options_init_schema(
    user_input: Mapping[str, Any] | None,
    stored_config: Mapping[str, Any] | None = None,
    stored_options: Mapping[str, Any] | None = None,
) -> vol.Schema:
    """Build options init schema.

    Args:
        user_input (Mapping[str, Any] | None): Values submitted for the current configuration or
            options flow step.
        stored_config (Mapping[str, Any] | None): Config-entry data used when an option has not been
            overridden yet.
        stored_options (Mapping[str, Any] | None): Existing options used to populate the initial
            options-flow form.

    Returns:
        vol.Schema: Form schema for the options-flow initial step.
    """
    option_values = stored_options or {}
    tracking_mode = _get_device_tracking_mode(
        bool(option_values.get(CONF_DEVICE_TRACKER_ENABLED, DEFAULT_DEVICE_TRACKER_ENABLED)),
        option_values.get(CONF_DEVICES, []),
    )

    config_values = stored_config or {}
    granular_sync_options = config_values.get(
        CONF_GRANULAR_SYNC_OPTIONS, DEFAULT_GRANULAR_SYNC_OPTIONS
    )
    defaults = {
        CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL,
        CONF_DEVICE_TRACKER_SCAN_INTERVAL: DEFAULT_DEVICE_TRACKER_SCAN_INTERVAL,
        CONF_DEVICE_TRACKER_CONSIDER_HOME: DEFAULT_DEVICE_TRACKER_CONSIDER_HOME,
        CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES: DEFAULT_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
        **option_values,
        **{item: config_values[item] for item in GRANULAR_SYNC_ITEMS if item in config_values},
        CONF_DEVICE_TRACKING_MODE: tracking_mode,
        CONF_GRANULAR_SYNC_OPTIONS: granular_sync_options,
        **(user_input or {}),
    }
    for key, (minimum, maximum) in OPTIONS_INIT_NUMBER_BOUNDS.items():
        defaults[key] = _normalize_int_option(defaults[key], minimum, maximum)

    return vol.Schema(
        {
            vol.Optional(
                CONF_SCAN_INTERVAL,
                default=defaults[CONF_SCAN_INTERVAL],
            ): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=OPTIONS_INIT_NUMBER_BOUNDS[CONF_SCAN_INTERVAL][0],
                    max=OPTIONS_INIT_NUMBER_BOUNDS[CONF_SCAN_INTERVAL][1],
                    step=1,
                    unit_of_measurement="seconds",
                )
            ),
            vol.Required(
                CONF_DEVICE_TRACKING_MODE,
                default=str(defaults[CONF_DEVICE_TRACKING_MODE]),
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=[
                        DEVICE_TRACKING_MODE_DISABLED,
                        DEVICE_TRACKING_MODE_ALL,
                        DEVICE_TRACKING_MODE_SELECTED,
                    ],
                    translation_key=CONF_DEVICE_TRACKING_MODE,
                    mode=selector.SelectSelectorMode.LIST,
                )
            ),
            vol.Optional(
                CONF_DEVICE_TRACKER_SCAN_INTERVAL,
                default=defaults[CONF_DEVICE_TRACKER_SCAN_INTERVAL],
            ): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=OPTIONS_INIT_NUMBER_BOUNDS[CONF_DEVICE_TRACKER_SCAN_INTERVAL][0],
                    max=OPTIONS_INIT_NUMBER_BOUNDS[CONF_DEVICE_TRACKER_SCAN_INTERVAL][1],
                    step=1,
                    unit_of_measurement="seconds",
                )
            ),
            vol.Optional(
                CONF_DEVICE_TRACKER_CONSIDER_HOME,
                default=defaults[CONF_DEVICE_TRACKER_CONSIDER_HOME],
            ): selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=OPTIONS_INIT_NUMBER_BOUNDS[CONF_DEVICE_TRACKER_CONSIDER_HOME][0],
                    max=OPTIONS_INIT_NUMBER_BOUNDS[CONF_DEVICE_TRACKER_CONSIDER_HOME][1],
                    step=1,
                    unit_of_measurement="seconds",
                )
            ),
            vol.Optional(
                CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
                default=defaults[CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES],
            ): selector.BooleanSelector(selector.BooleanSelectorConfig()),
            vol.Optional(
                CONF_GRANULAR_SYNC_OPTIONS,
                default=defaults[CONF_GRANULAR_SYNC_OPTIONS],
            ): selector.BooleanSelector(selector.BooleanSelectorConfig()),
            **_build_granular_sync_section(defaults),
        }
    )


def _build_device_tracker_schema(
    selected_devices: list[str], dt_entries: DeviceEntries
) -> vol.Schema:
    """Build the device tracker options schema.

    Args:
        selected_devices (list[str]): Previously configured MAC addresses.
        dt_entries (DeviceEntries): Device choices built from the current ARP table and stored MACs.

    Returns:
        vol.Schema: Device tracker form schema.
    """
    device_options: list[selector.SelectOptionDict] = [
        {"value": str(value), "label": str(label)} for value, label in dt_entries.items()
    ]
    return vol.Schema(
        {
            vol.Optional(CONF_DEVICES, default=selected_devices): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=device_options,
                    multiple=True,
                    mode=selector.SelectSelectorMode.LIST,
                )
            ),
            vol.Optional(CONF_MANUAL_DEVICES): selector.TextSelector(selector.TextSelectorConfig()),
        }
    )


async def _get_dt_entries(
    hass: HomeAssistant,
    config: Mapping[str, Any],
    selected_devices: Iterable[str],
    resolve_hostnames: bool = DEFAULT_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
) -> DeviceEntries:
    """Return device-tracker selector entries.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config (Mapping[str, Any]): Config entry data used to build the OPNsense client.
        selected_devices (Iterable[str]): Persisted MAC addresses that should remain selectable even
            when
            not currently present in either neighbor table.
        resolve_hostnames (bool): Whether OPNsense should reverse-resolve ARP hostnames for the
            device labels.

    Returns:
        DeviceEntries: Mapping of MAC addresses to user-facing labels.

    Raises:
        OPNsenseError: If neither neighbor table is available after a lookup failure.
    """  # pydoclint noqa: DOC503 - Re-raise the captured error without changing its concrete type.
    url = config[CONF_URL].strip()
    username: str = config[CONF_USERNAME]
    password: str = config[CONF_PASSWORD]
    verify_ssl: bool = config.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
    client = create_opnsense_client(
        hass=hass,
        url=url,
        username=username,
        password=password,
        verify_ssl=verify_ssl,
        throw_errors=True,
    )
    try:
        # dicts are ordered so put all previously selected items at the top
        entries: DeviceEntries = _build_selected_device_entries(selected_devices)
        arp_table: OPNsenseClient.ArpNdpTable | None = None
        ndp_table: OPNsenseClient.ArpNdpTable | None = None
        lookup_error: OPNsenseError | None = None
        try:
            arp_table = await client.get_arp_entries(resolve_hostnames=resolve_hostnames)
        except OPNsenseError as err:
            lookup_error = err
            _LOGGER.warning("Unable to load the OPNsense ARP table for device selection: %s", err)

        try:
            ndp_table = await client.get_ndp_entries()
        except OPNsenseError as err:
            if lookup_error is None:
                lookup_error = err
            _LOGGER.warning("Unable to load the OPNsense NDP table for device selection: %s", err)

        if arp_table is None and ndp_table is None and lookup_error is not None:
            raise lookup_error

        entries_by_mac: dict[str, list[OPNsenseClient.ArpNdpEntry]] = {}
        addresses_by_mac: dict[str, list[str]] = {}
        for table, is_ndp in ((arp_table, False), (ndp_table, True)):
            if table is None:
                continue
            for entry in table.entries:
                mac = entry.valid_mac
                address = entry.ipv6_address if is_ndp else entry.ipv4_address
                if not mac or (is_ndp and address is None):
                    continue
                entries_by_mac.setdefault(mac, []).append(entry)
                if address and address not in addresses_by_mac.setdefault(mac, []):
                    addresses_by_mac[mac].append(address)

        for mac, mac_entries in entries_by_mac.items():
            hostname = next((entry.hostname for entry in mac_entries if entry.hostname), None)
            manufacturer = next(
                (entry.manufacturer for entry in mac_entries if entry.manufacturer),
                None,
            )
            entries[mac] = _format_detected_device_label(
                mac,
                addresses_by_mac.get(mac, []),
                hostname,
                manufacturer,
            )

        # Sort entries: fallback labels first, then by numeric IP address.
        return dict(
            sorted(
                entries.items(),
                key=lambda item: _device_entry_sort_key(item[0], item[1], addresses_by_mac),
            )
        )
    finally:
        await client.async_close()


class OPNsenseConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for OPNsense."""

    # bumping this is what triggers async_migrate_entry for the component
    VERSION = 6

    def __init__(self) -> None:
        """Initialize transient config-flow storage."""
        self._config: dict[str, Any] = {}

    def _async_abort_if_url_conflict(
        self, *, url: str, carp: bool, exclude_entry_id: str | None = None
    ) -> ConfigFlowResult | None:
        """Abort when another entry reuses the same normalized URL.

        Args:
            url (str): Normalized OPNsense URL being configured.
            carp (bool): Whether the submitted entry is a CARP entry.
            exclude_entry_id (str | None): Config entry to exclude during reconfiguration.

        Returns:
            ConfigFlowResult | None: Conflict abort result, if applicable.
        """
        for existing_entry in self.hass.config_entries.async_entries(DOMAIN):
            if existing_entry.entry_id == exclude_entry_id:
                continue
            existing_url = existing_entry.data.get(CONF_URL)
            if not isinstance(existing_url, str):
                continue
            try:
                existing_url = _normalize_url(existing_url)
            except OPNsenseInvalidURL, ValueError:
                continue
            if existing_url != url:
                continue
            if is_carp_entry(existing_entry) != carp:
                return self.async_abort(reason="carp_device_url_conflict")
            if carp:
                return self.async_abort(reason="already_configured")
        return None

    async def async_step_user(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial user config step.

        Args:
            user_input (MutableMapping[str, Any] | None): Ignored initial menu payload.

        Returns:
            ConfigFlowResult: Menu containing device and CARP setup choices.
        """
        # Home Assistant Core also provides an ``opnsense`` integration. Its user-step
        # translation can be loaded before this custom integration and requires
        # ``doc_url`` while providing no labels for this menu. Supplying both values in
        # the flow result keeps the custom flow renderable regardless of which
        # translation bundle was cached first.
        return self.async_show_menu(
            step_id="user",
            menu_options=USER_MENU_OPTIONS,
            description_placeholders={"doc_url": CONFIG_FLOW_DOCUMENTATION_URL},
        )

    async def async_step_device(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the device setup flow.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted device connection and
                synchronization settings.

        Returns:
            ConfigFlowResult: Device form, granular-sync form, entry, or abort result.
        """
        errors: dict[str, Any] = {}
        if user_input is not None:
            user_input.update(user_input.pop(GRANULAR_SYNC_SECTION, {}))
            user_input[CONF_ENTRY_TYPE] = ENTRY_TYPE_DEVICE
            errors = await validate_input(hass=self.hass, user_input=user_input, errors=errors)
            if not errors:
                abort = self._async_abort_if_url_conflict(
                    url=user_input[CONF_URL],
                    carp=False,
                )
                if abort:
                    return abort

                # https://developers.home-assistant.io/docs/config_entries_config_flow_handler#unique-ids
                await self.async_set_unique_id(user_input.get(CONF_DEVICE_UNIQUE_ID))
                self._abort_if_unique_id_configured()

                if user_input[CONF_GRANULAR_SYNC_OPTIONS] and not SUPPORTS_CONDITIONAL_FIELDS:
                    self._config = dict(user_input)
                    return await self.async_step_granular_sync()

                return self.async_create_entry(
                    title=user_input[CONF_NAME],
                    data=user_input,
                )

        if not user_input:
            user_input = {}
        firmware = user_input.get(CONF_FIRMWARE_VERSION, "Unknown")

        return self.async_show_form(
            step_id="device",
            data_schema=_build_user_input_schema(user_input=user_input),
            errors=errors,
            description_placeholders={
                "firmware": firmware,
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_carp(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle CARP setup flow.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted CARP VIP connection settings.

        Returns:
            ConfigFlowResult: CARP form, created entry, or duplicate/conflict abort result.
        """
        errors: dict[str, Any] = {}
        if user_input is not None:
            errors = await validate_input(
                hass=self.hass,
                user_input=user_input,
                errors=errors,
                carp=True,
            )
            if not errors:
                abort = self._async_abort_if_url_conflict(
                    url=user_input[CONF_URL],
                    carp=True,
                )
                if abort:
                    return abort

                self._async_abort_entries_match({CONF_URL: user_input[CONF_URL]})

                return self.async_create_entry(
                    title=user_input[CONF_NAME],
                    data=user_input,
                )

        if not user_input:
            user_input = {}
        firmware = user_input.get(CONF_FIRMWARE_VERSION, "Unknown")

        return self.async_show_form(
            step_id="carp",
            data_schema=_build_carp_input_schema(user_input=user_input),
            errors=errors,
            description_placeholders={
                "firmware": firmware,
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_granular_sync(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the granular sync configuration step.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted granular sync payload, or `None`
                for first render.

        Returns:
            ConfigFlowResult: Next flow step or created config entry.
        """
        errors: dict[str, Any] = {}
        if user_input is not None:
            self._config.update(user_input)
            errors = await validate_input(
                hass=self.hass,
                user_input=self._config,
                errors=errors,
                expected_id=self._config.get(CONF_DEVICE_UNIQUE_ID),
            )
            if not errors:
                return self.async_create_entry(
                    title=self._config[CONF_NAME],
                    data=self._config,
                )

        if not user_input:
            user_input = {}

        return self.async_show_form(
            step_id="granular_sync",
            data_schema=_build_granular_sync_schema(user_input=user_input),
            errors=errors,
            description_placeholders={
                "firmware": self._config.get(CONF_FIRMWARE_VERSION, "Unknown"),
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_reconfigure(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle reconfigure flow step for an existing entry.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted reconfigure payload, or `None`
                for first render.

        Returns:
            ConfigFlowResult: Updated-and-reloaded entry result or form response.
        """
        errors: dict[str, Any] = {}
        reconfigure_entry = self._get_reconfigure_entry()
        self._config = dict(reconfigure_entry.data)

        if user_input is not None:
            self._config.update(user_input)
            if is_carp_entry(reconfigure_entry):
                errors = await validate_input(
                    hass=self.hass,
                    user_input=self._config,
                    errors=errors,
                    carp=True,
                )
                if not errors:
                    if self._config[CONF_URL] != reconfigure_entry.data[CONF_URL]:
                        abort = self._async_abort_if_url_conflict(
                            url=self._config[CONF_URL],
                            carp=True,
                            exclude_entry_id=reconfigure_entry.entry_id,
                        )
                        if abort:
                            return abort
                        self._async_abort_entries_match({CONF_URL: self._config[CONF_URL]})
                    return self.async_update_and_abort(
                        entry=reconfigure_entry,
                        title=self._config[CONF_NAME],
                        data=self._config,
                    )
            else:
                errors = await validate_input(
                    hass=self.hass,
                    user_input=self._config,
                    errors=errors,
                    expected_id=self._config.get(CONF_DEVICE_UNIQUE_ID),
                )

                if not errors:
                    if self._config[CONF_URL] != reconfigure_entry.data[CONF_URL]:
                        abort = self._async_abort_if_url_conflict(
                            url=self._config[CONF_URL],
                            carp=False,
                            exclude_entry_id=reconfigure_entry.entry_id,
                        )
                        if abort:
                            return abort

                    # https://developers.home-assistant.io/docs/config_entries_config_flow_handler#unique-ids
                    await self.async_set_unique_id(self._config.get(CONF_DEVICE_UNIQUE_ID))
                    self._abort_if_unique_id_mismatch()

                    # Keep this non-reloading helper paired with the config-entry
                    # update listener registered in async_setup_entry.
                    # async_update_reload_and_abort is deprecated for entries that
                    # also use add_update_listener.
                    return self.async_update_and_abort(
                        entry=reconfigure_entry,
                        data=self._config,
                    )

        if not user_input:
            user_input = {}
        firmware = self._config.get(CONF_FIRMWARE_VERSION, "Unknown")

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=(
                _build_carp_input_schema(user_input=user_input, stored_values=self._config)
                if is_carp_entry(reconfigure_entry)
                else _build_user_input_schema(
                    user_input=user_input, stored_values=self._config, reconf=True
                )
            ),
            errors=errors,
            description_placeholders={
                "firmware": firmware,
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_import(self, user_input: MutableMapping[str, Any]) -> ConfigFlowResult:
        """Handle YAML import by delegating to the device step.

        Args:
            user_input (MutableMapping[str, Any]): Imported configuration payload.

        Returns:
            ConfigFlowResult: Result returned from `async_step_device`.
        """
        return await self.async_step_device(user_input)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OPNsenseOptionsFlow:
        """Create options flow handler for an existing config entry.

        Args:
            config_entry (ConfigEntry): Config entry whose options are being edited.

        Returns:
            OPNsenseOptionsFlow: Options flow instance bound to the entry.
        """
        return OPNsenseOptionsFlow()


class OPNsenseOptionsFlow(OptionsFlow):
    """Handle option flow for OPNsense."""

    def __init__(self) -> None:
        """Initialize options flow state."""
        self._config: dict[str, Any] = {}
        self._options: dict[str, Any] = {}

    def _create_options_entry(self) -> ConfigFlowResult:
        """Persist the in-progress config/options state and create the options entry.

        Returns:
            ConfigFlowResult: Saved options-flow result.
        """
        self._options.pop(CONF_DEVICE_TRACKING_MODE, None)
        self.hass.config_entries.async_update_entry(
            entry=self.config_entry, data=self._config, options=self._options
        )
        return self.async_create_entry(data=self._options)

    async def async_step_init(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial options-flow step.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted options payload, or `None` for
                first render.

        Returns:
            ConfigFlowResult: Next options step or saved options entry result.
        """
        errors: dict[str, Any] = {}
        self._config = dict(self.config_entry.data)
        self._options = dict(self.config_entry.options)

        if is_carp_entry(self.config_entry):
            if user_input is not None:
                options = dict(self._options)
                options[CONF_SCAN_INTERVAL] = _normalize_int_option(
                    user_input.get(
                        CONF_SCAN_INTERVAL,
                        options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
                    ),
                    10,
                    300,
                )
                self._options = options
                return self.async_create_entry(data=self._options)

            if not user_input:
                user_input = {}

            return self.async_show_form(
                step_id="init",
                data_schema=_build_carp_options_schema(
                    user_input=user_input,
                    stored_options=self._options,
                ),
                errors=errors,
                description_placeholders={
                    "options_scope": "scan interval only for this CARP VIP entry",
                },
            )

        if user_input is not None:
            user_input.update(user_input.pop(GRANULAR_SYNC_SECTION, {}))
            tracking_mode = _resolve_device_tracking_mode(self._options, user_input)
            self._options.update(
                {
                    key: value
                    for key, value in user_input.items()
                    if key != CONF_DEVICE_TRACKING_MODE and key not in GRANULAR_SYNC_ITEMS
                }
            )
            for key, (minimum, maximum) in OPTIONS_INIT_NUMBER_BOUNDS.items():
                if key in self._options:
                    self._options[key] = _normalize_int_option(self._options[key], minimum, maximum)
            _apply_device_tracking_mode(self._options, tracking_mode)
            # Keep the chosen mode in-flow so multi-step options paths can branch
            # consistently before final save.
            self._options[CONF_DEVICE_TRACKING_MODE] = tracking_mode
            self._config[CONF_GRANULAR_SYNC_OPTIONS] = self._options.pop(
                CONF_GRANULAR_SYNC_OPTIONS, DEFAULT_GRANULAR_SYNC_OPTIONS
            )
            if self._config.get(CONF_GRANULAR_SYNC_OPTIONS):
                if not SUPPORTS_CONDITIONAL_FIELDS:
                    return await self.async_step_granular_sync()
                self._config.update(
                    {item: user_input[item] for item in GRANULAR_SYNC_ITEMS if item in user_input}
                )
                errors = await validate_input(
                    hass=self.hass,
                    user_input=self._config,
                    errors=errors,
                    expected_id=self._config.get(CONF_DEVICE_UNIQUE_ID),
                )
            else:
                for item in GRANULAR_SYNC_ITEMS:
                    self._config.pop(item, None)
            if not errors:
                if tracking_mode == DEVICE_TRACKING_MODE_SELECTED:
                    return await self.async_step_device_tracker()

                return self._create_options_entry()

        return self.async_show_form(
            step_id="init",
            data_schema=_build_options_init_schema(
                user_input=user_input, stored_config=self._config, stored_options=self._options
            ),
            errors=errors,
            description_placeholders={
                "options_scope": "all available integration and device-tracker options",
                "firmware": self._config.get(CONF_FIRMWARE_VERSION, "Unknown"),
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_granular_sync(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle granular sync options in options flow.

        Args:
            user_input (MutableMapping[str, Any] | None): Submitted granular sync payload, or `None`
                for first render.

        Returns:
            ConfigFlowResult: Next options step or saved options entry result.
        """
        errors: dict[str, Any] = {}
        if user_input is not None:
            self._config.update(user_input)
            errors = await validate_input(
                hass=self.hass,
                user_input=self._config,
                errors=errors,
                expected_id=self._config.get(CONF_DEVICE_UNIQUE_ID),
            )
            if not errors:
                tracking_mode = _resolve_device_tracking_mode(self._options)
                if tracking_mode == DEVICE_TRACKING_MODE_SELECTED:
                    return await self.async_step_device_tracker()
                _LOGGER.debug("Updating options from granular sync")

                return self._create_options_entry()

        if not user_input:
            user_input = {}

        return self.async_show_form(
            step_id="granular_sync",
            data_schema=_build_granular_sync_schema(
                user_input=user_input,
                stored_values=self._config,
            ),
            errors=errors,
            description_placeholders={
                "firmware": self._config.get(CONF_FIRMWARE_VERSION, "Unknown"),
                "min_firmware": OPNsenseClient.get_firmware_requirements().minimum,
            },
        )

    async def async_step_device_tracker(
        self, user_input: MutableMapping[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the device tracker options step.

        Args:
            user_input (MutableMapping[str, Any] | None): User-submitted form data.

        Returns:
            ConfigFlowResult: The next form step or the saved options entry.

        Raises:
            OPNsenseError: If loading available device trackers from OPNsense fails.
        """
        errors: dict[str, Any] = {}
        selected_devices: list[str] = _merge_selected_devices(self._options.get(CONF_DEVICES, []))
        if user_input is not None:
            self._options.update(
                {
                    key: value
                    for key, value in user_input.items()
                    if key not in (CONF_DEVICE_TRACKING_MODE, CONF_MANUAL_DEVICES)
                }
            )
            manual_devices = _parse_manual_devices(user_input.get(CONF_MANUAL_DEVICES))
            selected_from_form = user_input.get(CONF_DEVICES, [])
            self._options[CONF_DEVICES] = _merge_selected_devices(
                selected_from_form, manual_devices
            )
            if not self._options.get(CONF_DEVICE_TRACKER_ENABLED):
                self._options.pop(CONF_DEVICES, None)
                self._config.pop(TRACKED_MACS, None)

            return self._create_options_entry()

        try:
            dt_entries: DeviceEntries = await _get_dt_entries(
                hass=self.hass,
                config=self.config_entry.data,
                selected_devices=selected_devices,
                resolve_hostnames=bool(
                    self._options.get(
                        CONF_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
                        DEFAULT_DEVICE_TRACKER_RESOLVE_HOSTNAMES,
                    )
                ),
            )
        except OPNsenseError as err:
            validation_error = _get_validation_error_details(error=err, user_input=self._config)
            if validation_error is None:
                raise
            error_key, log_message = validation_error
            _LOGGER.warning("Failed to load device tracker entries: %s", log_message)
            errors["base"] = error_key
            dt_entries = {
                mac: f"Not currently detected [{mac}]"
                for mac in _merge_selected_devices(selected_devices)
            }

        return self.async_show_form(
            step_id="device_tracker",
            data_schema=_build_device_tracker_schema(
                selected_devices=selected_devices,
                dt_entries=dt_entries,
            ),
            errors=errors,
        )
