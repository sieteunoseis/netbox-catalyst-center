"""
Device sync from Catalyst Center to NetBox, shared by the manual Sync button and the auto-sync job.

DeviceSyncer holds the field/interface/PoE/hardware sync helpers (moved verbatim from
SyncDeviceFromDNACView); sync_device() is the entry point for non-view callers.
"""

import logging
import re
from dataclasses import dataclass, field

from dcim.models import InventoryItem, Manufacturer
from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from ipam.models import IPAddress

from .autosync_logic import effective_owner, ip_action, legacy_platform_slug, make_slug

logger = logging.getLogger(__name__)


@dataclass
class SyncResult:
    """Outcome of syncing one device. ``changes`` holds every message manual sync shows;
    ``changed`` is True only when NetBox data actually changed."""

    success: bool
    error: str = ""
    not_found: bool = False
    changes: list = field(default_factory=list)
    changed: bool = False


def is_valid_mac(value):
    """Check if a value looks like a MAC address."""
    if not value:
        return False
    # Remove common separators and check if it's 12 hex characters
    cleaned = re.sub(r"[:\-\.]", "", value.lower())
    return bool(re.match(r"^[0-9a-f]{12}$", cleaned))


def get_device_mac(device):
    """Get the first valid MAC address from device interfaces."""
    for iface in device.interfaces.all():
        if iface.mac_address and is_valid_mac(str(iface.mac_address)):
            return str(iface.mac_address)
    return None


def get_device_lookup_method(device):
    """
    Determine the lookup method for a device based on configured mappings.

    Returns:
        tuple: (lookup_method, has_required_data)
        - lookup_method: "hostname", "mac", or None if no mapping matches
        - has_required_data: True if device has the data needed for lookup
    """
    config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
    mappings = config.get("device_mappings", [])

    if not device.device_type:
        return None, False

    # Get device info for matching
    manufacturer = device.device_type.manufacturer
    manufacturer_slug = manufacturer.slug.lower() if manufacturer and manufacturer.slug else ""
    manufacturer_name = manufacturer.name.lower() if manufacturer and manufacturer.name else ""
    device_type_slug = device.device_type.slug.lower() if device.device_type.slug else ""
    device_type_model = device.device_type.model.lower() if device.device_type.model else ""

    # Check each mapping
    for mapping in mappings:
        manufacturer_pattern = mapping.get("manufacturer", "").lower()
        device_type_pattern = mapping.get("device_type", "").lower()
        lookup = mapping.get("lookup", "hostname")

        # Check manufacturer match (against both slug and name)
        manufacturer_match = False
        if manufacturer_pattern:
            try:
                if re.search(manufacturer_pattern, manufacturer_slug, re.IGNORECASE) or re.search(
                    manufacturer_pattern, manufacturer_name, re.IGNORECASE
                ):
                    manufacturer_match = True
            except re.error:
                # Invalid regex, try literal match
                if manufacturer_pattern in manufacturer_slug or manufacturer_pattern in manufacturer_name:
                    manufacturer_match = True

        if not manufacturer_match:
            continue

        # Check device_type match if specified (against both slug and model)
        if device_type_pattern:
            device_type_match = False
            try:
                if re.search(device_type_pattern, device_type_slug, re.IGNORECASE) or re.search(
                    device_type_pattern, device_type_model, re.IGNORECASE
                ):
                    device_type_match = True
            except re.error:
                if device_type_pattern in device_type_slug or device_type_pattern in device_type_model:
                    device_type_match = True

            if not device_type_match:
                continue

        # Mapping matches! Return lookup type and check if device has required data
        # lookup can be:
        #   - "network_device" - tries ipAddress, then hostname, then fetches all (for Cisco infra)
        #   - "client" - uses MAC address only (for wireless clients like Vocera)
        #   - Legacy: "hostname", "ipAddress", "mac" still supported
        if lookup == "client" or lookup == "mac":
            # Wireless client lookup - MAC only
            mac = get_device_mac(device)
            return "client", mac is not None
        else:
            # Network device lookup - ipAddress > hostname > fetch all
            # Check if device has hostname or IP
            has_hostname = bool(device.name)
            has_ip = device.primary_ip4 is not None or device.primary_ip6 is not None
            return "network_device", (has_hostname or has_ip)

    return None, False


def parse_interface_stack_member(interface_name):
    """
    Parse the stack member number from an interface name.

    Cisco stacked switches use interface naming like:
    - GigabitEthernet1/0/1 -> member 1
    - GigabitEthernet2/0/1 -> member 2
    - TenGigabitEthernet1/1/1 -> member 1

    The first number in the slot/port notation indicates the stack member.
    Logical interfaces (VLAN, Loopback, Tunnel, Port-channel, etc.) return None
    as they should be assigned to the master device.

    Args:
        interface_name: The interface name (e.g., "GigabitEthernet2/0/1")

    Returns:
        int: Stack member number (1-based), or None for logical interfaces
    """
    if not interface_name:
        return None

    # Logical/shared interfaces go to master (return None)
    # These are interfaces that don't belong to a specific stack member
    # Note: AppGigabitEthernet is NOT in this list - it has member numbers (e.g., AppGigabitEthernet1/0/1)
    logical_prefixes = (
        "vlan",
        "loopback",
        "tunnel",
        "port-channel",
        "po",
        "nve",
        "bdi",
        "null",
        "mgmt",
        "management",
        "stackport",  # Stack interconnect ports
        "stacksub",  # Stack sub-interfaces
        "cpu",  # CPU interfaces
        "ucse",  # UCS-E interfaces
        "embedded",  # Embedded service interfaces
        "internal",  # Internal interfaces
        "service",  # Service interfaces
        "async",  # Async interfaces
        "virtual",  # Virtual interfaces
        "pseudowire",  # Pseudowire interfaces
        "bvi",  # Bridge Virtual Interface
        "dialer",  # Dialer interfaces
        "virtual-access",  # Virtual access interfaces
        "virtual-template",  # Virtual template interfaces
    )
    iface_lower = interface_name.lower()
    if any(iface_lower.startswith(prefix) for prefix in logical_prefixes):
        return None

    # For subinterfaces (contain a dot), extract the base interface name
    # Physical subinterfaces like TenGigabitEthernet2/1/8.3012 should go to member 2
    base_name = interface_name.split(".")[0] if "." in interface_name else interface_name

    # Physical interface pattern: InterfaceType<member>/<module>/<port>
    # Examples: GigabitEthernet1/0/1, TenGigabitEthernet2/1/1, FastEthernet1/0/1
    # The pattern captures the first number after the interface type name
    match = re.match(r"^[A-Za-z]+(\d+)/", base_name)
    if match:
        return int(match.group(1))

    # If we can't parse the stack member, return None (goes to master as logical)
    # This is safer than guessing for unparseable interface names
    return None


def is_virtual_chassis_enabled():
    """Check if virtual chassis import is enabled in plugin configuration."""
    config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
    return config.get("enable_virtual_chassis", False)


def resolve_software_type(dnac_data):
    """
    Platform parent name for a Catalyst Center device.

    Uses CC's ``softwareType`` (e.g. "IOS-XE"). Devices that report none, such as APs, fall back
    to the ``software_type_by_family`` setting keyed by CC family (case-insensitive).
    """
    software_type = dnac_data.get("software_type")
    if software_type:
        return software_type
    family = (dnac_data.get("device_family") or "").strip().lower()
    if not family:
        return None
    config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
    mapping = config.get("software_type_by_family") or {}
    for fam, value in mapping.items():
        if fam.strip().lower() == family and value:
            return value
    return None


def resolve_platform(software_type, software_version):
    """
    Get or create the child Platform for a software version, under its software-type parent.

    Slugs hold only letters, digits, underscores and hyphens, so the platform
    can be edited in NetBox (#30). A platform made by an older version with a
    dotted slug is found by that slug and its slug is fixed in place.
    """
    from dcim.models import Platform

    parent, _ = Platform.objects.get_or_create(slug=make_slug(software_type), defaults={"name": software_type})

    slug = make_slug(f"{software_type}-{software_version}")
    child = Platform.objects.filter(slug=slug).first()
    if child is None:
        child = Platform.objects.filter(slug=legacy_platform_slug(software_type, software_version)).first()
        if child is not None:
            child.slug = slug
            child.save()
    if child is None:
        child = Platform.objects.create(slug=slug, name=software_version, parent=parent)
    if child.parent != parent:
        child.parent = parent
        child.save()
    return child


def resolve_device_type(manufacturer, platform_id):
    """
    Find or create a DeviceType for a Catalyst Center platformId.

    Lookup order (Catalyst Center returns the part number, e.g. ``C9300-48P``,
    which the netbox-community devicetype-library stores in ``part_number`` —
    not ``model``):

    1. ``part_number__iexact=platform_id`` — preferred, matches the library convention
    2. ``model__iexact=platform_id`` — backwards-compatible with prior plugin versions
    3. Create a new DeviceType with ``model=platform_id``

    Returns ``(device_type, created)``.
    """
    from dcim.models import DeviceType

    if not platform_id:
        return None, False

    dt = DeviceType.objects.filter(manufacturer=manufacturer, part_number__iexact=platform_id).first()
    if dt:
        return dt, False

    dt = DeviceType.objects.filter(manufacturer=manufacturer, model__iexact=platform_id).first()
    if dt:
        return dt, False

    dt = DeviceType.objects.create(
        manufacturer=manufacturer,
        model=platform_id,
        slug=make_slug(platform_id),
    )
    return dt, True


def stack_priority_map(stack_members):
    """Return ({SERIAL: priority}, active_serial) from get_device_stack() members."""
    priorities = {}
    active_serial = None
    for m in stack_members or []:
        serial = (m.get("serial_number") or "").upper()
        if not serial:
            continue
        if isinstance(m.get("priority"), int) and 1 <= m["priority"] <= 255:
            priorities[serial] = m["priority"]
        if m.get("role") == "ACTIVE":
            active_serial = serial
    return priorities, active_serial


def apply_stack_priorities(vc, stack_members):
    """
    Update vc_priority on each Virtual Chassis member (matched by serial) and
    set the VC master to the ACTIVE switch reported by Catalyst Center.

    Returns:
        list[str]: human-readable change descriptions.
    """
    priorities, active_serial = stack_priority_map(stack_members)
    if not priorities and not active_serial:
        return ["Stack: no stack member data from Catalyst Center"]

    changes = []
    active_device = None
    for member in vc.members.all():
        serial = (member.serial or "").upper()
        if not serial:
            continue
        if serial == active_serial:
            active_device = member
        prio = priorities.get(serial)
        if prio is not None and member.vc_priority != prio:
            changes.append(f"Stack: {member.name} priority {member.vc_priority} → {prio}")
            member.vc_priority = prio
            member.save()

    if active_device and vc.master_id != active_device.pk:
        old = vc.master.name if vc.master else "None"
        vc.master = active_device
        vc.save()
        changes.append(f"Stack: master {old} → {active_device.name}")

    return changes or ["Stack: priorities and master already in sync"]


class DeviceSyncer:
    """Sync helpers for one NetBox device from Catalyst Center data."""

    def lookup(self, device, client):
        """Fetch CC data for a device the way manual sync does (management IP, then hostname)."""
        lookup_method, _ = get_device_lookup_method(device)
        if lookup_method == "network_device":
            management_ip = None
            if device.primary_ip4:
                management_ip = str(device.primary_ip4.address.ip)
            elif device.primary_ip6:
                management_ip = str(device.primary_ip6.address.ip)
            # Use VC name for virtual chassis members (original hostname)
            lookup_hostname = device.virtual_chassis.name if device.virtual_chassis else device.name
            return client.get_network_device(lookup_hostname, management_ip=management_ip)
        if lookup_method == "client":
            mac_address = get_device_mac(device)
            if mac_address:
                return client.get_client_detail(mac_address)
            return {"error": "No MAC address found"}
        return {"error": "Device not configured for Catalyst Center lookup"}

    def sync(
        self,
        device,
        client,
        fields,
        *,
        dnac_data=None,
        allow_ip_create=True,
        overwrite_ips=False,
        hardware_kinds=("power_supplies", "modules"),
    ):
        """
        Sync the named fields from Catalyst Center onto ``device``.

        fields: subset of ip, serial, location, device_type, platform, cc_id, cc_series, cc_role,
        interfaces, poe, power_supplies, stack. ``dnac_data`` skips the lookup when given.
        allow_ip_create=False never creates an IP or moves one from another device.
        """
        from dcim.models import DeviceType
        from django.utils import timezone

        if dnac_data is None:
            dnac_data = self.lookup(device, client)
        if "error" in dnac_data:
            return SyncResult(success=False, error=dnac_data["error"], not_found=bool(dnac_data.get("not_found")))

        changes = []
        device_changed = False
        changed = False

        # Sync IP address
        if "ip" in fields:
            dnac_ip = dnac_data.get("management_ip") or dnac_data.get("ip_address")
            if dnac_ip:
                ip_result = self._sync_ip_address(device, dnac_ip, allow_create=allow_ip_create)
                if ip_result.get("error"):
                    # Non-fatal: skip IP sync but continue with other fields
                    changes.append(f"IP skipped: {ip_result['error']}")
                else:
                    changes.extend(ip_result.get("changes", []))
                    if ip_result.get("changed"):
                        device_changed = True

        # Sync serial number
        if "serial" in fields:
            dnac_serial = dnac_data.get("serial_number")
            if dnac_serial:
                # For VC members, extract the serial for this specific member
                if device.virtual_chassis and device.vc_position:
                    serial_list = [s.strip() for s in dnac_serial.split(",") if s.strip()]
                    member_serial = (
                        serial_list[device.vc_position - 1] if device.vc_position <= len(serial_list) else ""
                    )
                    if member_serial and device.serial != member_serial:
                        device.serial = member_serial
                        changes.append(f"Serial: {member_serial}")
                        device_changed = True
                elif device.serial != dnac_serial:
                    # Non-VC device - use full serial (may be comma-separated for stacks)
                    device.serial = dnac_serial
                    changes.append(f"Serial: {dnac_serial}")
                    device_changed = True

        # Sync SNMP location to comments
        if "location" in fields:
            dnac_location = dnac_data.get("snmp_location")
            if dnac_location:
                location_prefix = "SNMP Location: "
                if location_prefix not in (device.comments or ""):
                    if device.comments:
                        device.comments = f"{device.comments}\n\n{location_prefix}{dnac_location}"
                    else:
                        device.comments = f"{location_prefix}{dnac_location}"
                    changes.append("Added SNMP location to comments")
                    device_changed = True

        # Sync Device Type from CC platform_id
        if "device_type" in fields:
            platform_id = dnac_data.get("platform")
            if platform_id:
                # Deduplicate platform if it contains duplicates (e.g., "C9800-40-K9, C9800-40-K9")
                if "," in platform_id:
                    platform_parts = [p.strip() for p in platform_id.split(",")]
                    seen = set()
                    unique_parts = []
                    for p in platform_parts:
                        if p and p not in seen:
                            seen.add(p)
                            unique_parts.append(p)
                    platform_id = unique_parts[0] if unique_parts else platform_id

                cisco_mfr, _ = Manufacturer.objects.get_or_create(slug="cisco", defaults={"name": "Cisco"})
                device_type, dt_created = DeviceType.objects.get_or_create(
                    manufacturer=cisco_mfr,
                    model=platform_id,
                    defaults={"slug": make_slug(platform_id)},
                )
                if device.device_type != device_type:
                    old_type = device.device_type.model if device.device_type else "None"
                    device.device_type = device_type
                    changes.append(f"Device Type: {old_type} → {platform_id}")
                    device_changed = True

        # Sync Platform (software type as parent, software version as child)
        if "platform" in fields:
            software_type = resolve_software_type(dnac_data)  # e.g., "IOS-XE", "IOS", AP fallback
            software_version = dnac_data.get("software_version")  # e.g., "17.9.4a"

            if software_type and software_version:
                child_platform = resolve_platform(software_type, software_version)

                if device.platform != child_platform:
                    old_platform = device.platform.name if device.platform else "None"
                    device.platform = child_platform
                    changes.append(f"Platform: {old_platform} → {software_type}/{software_version}")
                    device_changed = True

        # Sync custom fields (individual fields)
        pending_tag = None
        stamped = False
        if {"cc_id", "cc_series", "cc_role"} & set(fields):
            cf_changes, pending_tag = self._sync_custom_fields(
                device, dnac_data, "cc_id" in fields, "cc_series" in fields, "cc_role" in fields
            )
            changes.extend(cf_changes)
            if cf_changes:
                device_changed = True
                stamped = True  # _sync_custom_fields stamps cc_last_sync

        # Stamp cc_last_sync whenever anything on the device changed
        if device_changed and not stamped:
            device.custom_field_data["cc_last_sync"] = timezone.now().isoformat()

        # Save device if any changes were made
        if device_changed:
            device.save()
            changed = True

        # Add tag AFTER device.save() — M2M .add() triggers signals that can
        # refresh the device from DB, discarding unsaved in-memory changes
        if pending_tag:
            device.tags.add(pending_tag)

        # Invalidate Catalyst Center cache so the page reload gets fresh data
        from django.core.cache import cache as django_cache

        lookup_hostname = device.virtual_chassis.name if device.virtual_chassis else device.name
        django_cache.delete(f"catalyst_device_{lookup_hostname}")
        django_cache.delete("catalyst_all_devices")

        device_id = dnac_data.get("device_id")

        # Sync interfaces (after device save, as interfaces are separate objects)
        if "interfaces" in fields:
            if device_id:
                try:
                    iface_result = self._sync_interfaces(device, client, device_id, overwrite_ips=overwrite_ips)
                    changes.extend(iface_result.get("changes", []))
                    changed = changed or bool(iface_result.get("changes"))
                except Exception as e:
                    changes.append(f"Interfaces: error - {str(e)}")
            else:
                changes.append("Interfaces: skipped (no device ID)")

        # Sync POE data (separate API call)
        if "poe" in fields:
            if device_id:
                try:
                    poe_result = self._sync_poe(device, client, device_id)
                    changes.extend(poe_result.get("changes", []))
                    changed = changed or bool(poe_result.get("changes"))
                except Exception as e:
                    changes.append(f"POE: error - {str(e)}")
            else:
                changes.append("POE: skipped (no device ID)")

        # Sync power supplies — only invoke standalone if interface sync didn't
        # already do it (the interface sync path runs PSU sync as a freebie
        # since both share the same equipment endpoint).
        if "power_supplies" in fields and "interfaces" not in fields:
            if device_id:
                try:
                    equipment_result = client.get_device_equipment(device_id)
                    if "error" in equipment_result:
                        changes.append(f"Power supplies: error - {equipment_result['error']}")
                    else:
                        members = None
                        if device.virtual_chassis:
                            members = {d.vc_position: d for d in device.virtual_chassis.members.all()}
                        psu_count, module_count = self._sync_hardware_items(
                            device, equipment_result, members, kinds=hardware_kinds
                        )
                        changes.append(
                            f"Power supplies: {psu_count} synced" if psu_count else "Power supplies: no changes"
                        )
                        if module_count:
                            changes.append(f"Modules: {module_count} synced")
                        changed = changed or bool(psu_count or module_count)
                except Exception as e:
                    changes.append(f"Power supplies: error - {str(e)}")
            else:
                changes.append("Power supplies: skipped (no device ID)")

        # Sync StackWise priorities + active switch onto the Virtual Chassis
        if "stack" in fields and device.virtual_chassis:
            if device_id:
                stack_result = client.get_device_stack(device_id)
                if "error" in stack_result:
                    changes.append(f"Stack: error - {stack_result['error']}")
                else:
                    stack_changes = apply_stack_priorities(device.virtual_chassis, stack_result.get("members", []))
                    changes.extend(stack_changes)
                    changed = changed or bool(stack_changes)
            else:
                changes.append("Stack: skipped (no device ID)")

        return SyncResult(success=True, changes=changes, changed=changed)

    def _sync_custom_fields(self, device, dnac_data, sync_id=True, sync_series=True, sync_role=True):
        """Sync Catalyst Center custom fields. Returns list of change descriptions and pending tag."""
        from django.utils import timezone
        from extras.models import Tag

        changes = []
        pending_tag = None  # Defer tags.add() to after device.save()

        # Sync individual fields based on flags
        if sync_id:
            new_id = dnac_data.get("device_id")
            if new_id:
                current_value = device.custom_field_data.get("cc_device_id")
                if current_value != new_id:
                    device.custom_field_data["cc_device_id"] = new_id
                    changes.append(f"Catalyst Center ID: {new_id[:20]}...")

                # Prepare Catalyst Center tag (added after device.save() to avoid
                # M2M signal refreshing the device and discarding in-memory changes)
                cc_tag, _ = Tag.objects.get_or_create(
                    slug="catalyst-center",
                    defaults={
                        "name": "Catalyst Center",
                        "color": "00bcd4",  # Cisco teal
                        "description": "Device imported from or managed by Cisco Catalyst Center",
                    },
                )
                if cc_tag not in device.tags.all():
                    pending_tag = cc_tag
                    changes.append("Tag: catalyst-center (added)")

        if sync_series:
            new_series = dnac_data.get("series")
            if new_series:
                current_value = device.custom_field_data.get("cc_series")
                if current_value != new_series:
                    device.custom_field_data["cc_series"] = new_series
                    changes.append(f"Catalyst Center Series: {new_series}")

        if sync_role:
            new_role = dnac_data.get("role")
            if new_role:
                current_value = device.custom_field_data.get("cc_role")
                if current_value != new_role:
                    device.custom_field_data["cc_role"] = new_role
                    changes.append(f"Catalyst Center Role: {new_role}")

        # Update last sync time when any custom field is synced
        if changes:
            device.custom_field_data["cc_last_sync"] = timezone.now().isoformat()
            changes.append(f"cc_last_sync: {timezone.now().strftime('%Y-%m-%d %H:%M')}")

        return changes, pending_tag

    def _sync_ip_address(self, device, dnac_ip, allow_create=True):
        """Sync IP address from Catalyst Center to device. Returns dict with changes and error.

        allow_create=False only sets an IP that is already assigned to this device as primary;
        creating an IP or moving one from elsewhere is reported as needing a manual sync.
        """
        import ipaddress as ipaddress_mod

        try:
            ipaddress_mod.ip_address(dnac_ip)
        except ValueError:
            return {
                "error": f"Catalyst Center returned '{dnac_ip}' as the management IP, which is not a valid IP address. Skipping IP sync."
            }

        # Match the host address with any prefix length (10.1.1.1/24 counts as 10.1.1.1). When NetBox
        # holds several records for it, prefer the current primary, then one on this device, then /32.
        candidates = list(IPAddress.objects.filter(address__net_host=dnac_ip))

        def _rank(ip):
            on_device = getattr(ip.assigned_object, "device", None) == device
            return (ip.pk != device.primary_ip4_id, not on_device, ip.address.prefixlen != 32, ip.pk)

        existing_ip = min(candidates, key=_rank) if candidates else None
        changes = []
        changed = False

        owner_vc_id = None
        if existing_ip is None:
            owner_id = -1
        elif existing_ip.assigned_object is not None and getattr(existing_ip.assigned_object, "device", None):
            owner = existing_ip.assigned_object.device
            owner_id, owner_vc_id = owner.pk, owner.virtual_chassis_id
        else:
            owner_id = None
        # An IP on another member of this device's virtual chassis is this device's own
        owner_id = effective_owner(owner_id, owner_vc_id, device.pk, device.virtual_chassis_id)
        action = ip_action(owner_id, device.pk, device.primary_ip4_id == getattr(existing_ip, "pk", None), allow_create)

        if action == "noop":
            return {"changes": [], "changed": False}
        if action == "skip":
            where = {-1: "not in NetBox", None: "unassigned"}.get(owner_id, "assigned to another device")
            return {"error": f"needs manual sync: IP {dnac_ip} is {where}"}
        if action == "set":
            device.primary_ip4 = existing_ip
            changes.append(f"Primary IP: {dnac_ip}")
            changed = True
        elif action == "move":
            interface = device.interfaces.first()
            if not interface:
                return {"error": f"IP {dnac_ip} exists but device has no interfaces to assign it to"}
            # Reassign the IP to this device's interface
            existing_ip.assigned_object = interface
            existing_ip.save()
            device.primary_ip4 = existing_ip
            changes.append(f"Primary IP: {dnac_ip} (reassigned)")
            changed = True
        else:  # create
            interface = device.interfaces.first()
            if not interface:
                return {"error": "Device has no interfaces to assign IP to"}
            new_ip = IPAddress(
                address=f"{dnac_ip}/32",
                assigned_object=interface,
                description="Synced from Catalyst Center",
            )
            new_ip.save()
            device.primary_ip4 = new_ip
            changes.append(f"Primary IP: {dnac_ip} (created)")
            changed = True

        return {"changes": changes, "changed": changed}

    def _sync_interfaces(self, device, client, device_id, overwrite_ips=False):
        """
        Sync interfaces from Catalyst Center to NetBox device.

        Args:
            device: NetBox Device object
            client: Catalyst Center client
            device_id: Catalyst Center device ID
            overwrite_ips: If True, remove IPs on synced interfaces that aren't in CC data

        Returns dict with "changes" list.
        """
        from dcim.models import Interface

        changes = []

        # Fetch interfaces from CC
        iface_result = client.get_device_interfaces(device_id)
        if "error" in iface_result:
            changes.append(f"Interfaces: error - {iface_result['error']}")
            return {"changes": changes}

        cc_interfaces = iface_result.get("interfaces", [])
        if not cc_interfaces:
            changes.append("Interfaces: none found in CC")
            return {"changes": changes}

        # Fetch equipment/transceiver data for accurate interface type detection
        equipment_result = client.get_device_equipment(device_id)
        transceivers = equipment_result.get("transceivers", {}) if "error" not in equipment_result else {}

        # For VC members, filter interfaces to only those belonging to this member
        if device.virtual_chassis and device.vc_position:
            member_num = device.vc_position
            is_master = device.virtual_chassis.master == device
            filtered_interfaces = []
            for iface in cc_interfaces:
                iface_name = iface.get("name", "")
                slot_num = parse_interface_stack_member(iface_name)
                if slot_num == member_num:
                    # Physical interface belongs to this member
                    filtered_interfaces.append(iface)
                elif slot_num is None and is_master:
                    # Logical interface (VLAN, Loopback, Port-channel) - assign to master only
                    filtered_interfaces.append(iface)
            cc_interfaces = filtered_interfaces

        # Get existing interfaces on device - build lookup with original, normalized, and VC-adjusted names
        existing_interfaces = self._build_interface_lookup(device)

        # Get rename setting for VC template interfaces
        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        vc_rename = config.get("vc_rename_template_interfaces", True)

        created_count = 0
        updated_count = 0
        skipped_count = 0
        renamed_count = 0

        # Track interfaces and their synced IPs for overwrite mode
        # Maps interface pk -> set of IP addresses (without prefix) synced from CC
        synced_interface_ips = {}

        for cc_iface in cc_interfaces:
            iface_name = cc_iface.get("name")
            if not iface_name:
                continue

            # Map CC interface type to NetBox type, using transceiver data if available
            transceiver = transceivers.get(iface_name)
            netbox_type = self._map_interface_type(cc_iface, transceiver=transceiver)

            # Check if interface exists - try both original and normalized name
            normalized_name = self._normalize_interface_name(iface_name)
            nb_iface = existing_interfaces.get(iface_name) or existing_interfaces.get(normalized_name)

            if nb_iface:
                iface_updated = False

                # If matched via VC-adjusted name, optionally rename to match CC
                if nb_iface.name != iface_name and nb_iface.name != normalized_name:
                    if vc_rename:
                        nb_iface.name = iface_name
                        iface_updated = True
                        renamed_count += 1

                # Update type if different
                if nb_iface.type != netbox_type:
                    nb_iface.type = netbox_type
                    iface_updated = True

                # Update MAC if available and different
                cc_mac = self._normalize_mac(cc_iface.get("mac_address"))
                if cc_mac and str(nb_iface.mac_address).upper() != cc_mac:
                    nb_iface.mac_address = cc_mac
                    iface_updated = True

                # Update description if available
                cc_desc = cc_iface.get("description")
                if cc_desc and nb_iface.description != cc_desc:
                    nb_iface.description = cc_desc
                    iface_updated = True

                # Update MTU if available
                cc_mtu = self._convert_mtu(cc_iface.get("mtu"))
                if cc_mtu and nb_iface.mtu != cc_mtu:
                    nb_iface.mtu = cc_mtu
                    iface_updated = True

                # Update speed if available
                cc_speed = cc_iface.get("speed")
                if cc_speed:
                    speed_kbps = self._convert_speed_to_kbps(cc_speed)
                    if speed_kbps and nb_iface.speed != speed_kbps:
                        nb_iface.speed = speed_kbps
                        iface_updated = True

                # Update duplex if available
                cc_duplex = cc_iface.get("duplex")
                if cc_duplex:
                    nb_duplex = self._map_duplex(cc_duplex)
                    if nb_duplex and nb_iface.duplex != nb_duplex:
                        nb_iface.duplex = nb_duplex
                        iface_updated = True

                # Update enabled status
                admin_status = cc_iface.get("admin_status", "").upper()
                is_enabled = admin_status == "UP"
                if nb_iface.enabled != is_enabled:
                    nb_iface.enabled = is_enabled
                    iface_updated = True

                # Update mode (access/tagged/trunk) if available
                cc_port_mode = cc_iface.get("port_mode")
                if cc_port_mode:
                    nb_mode = self._map_port_mode(cc_port_mode)
                    if nb_mode and nb_iface.mode != nb_mode:
                        nb_iface.mode = nb_mode
                        iface_updated = True

                if iface_updated:
                    nb_iface.save()
                    updated_count += 1
                else:
                    skipped_count += 1

                # Sync IP address for existing interface (update mask if changed)
                ip_addr = cc_iface.get("ip_address")
                ip_mask = cc_iface.get("ip_mask")
                if ip_addr and ip_mask:
                    self._sync_interface_ip(nb_iface, ip_addr, ip_mask)
                    # Track this IP for overwrite mode
                    if nb_iface.pk not in synced_interface_ips:
                        synced_interface_ips[nb_iface.pk] = set()
                    synced_interface_ips[nb_iface.pk].add(ip_addr)
                elif overwrite_ips:
                    # Interface has no IP in CC, track for deletion
                    if nb_iface.pk not in synced_interface_ips:
                        synced_interface_ips[nb_iface.pk] = set()
            else:
                # Create new interface
                admin_status = cc_iface.get("admin_status", "").upper()
                is_enabled = admin_status == "UP"

                new_iface = Interface(
                    device=device,
                    name=iface_name,
                    type=netbox_type,
                    description=cc_iface.get("description") or "",
                    mtu=self._convert_mtu(cc_iface.get("mtu")),
                    enabled=is_enabled,
                )

                # Set MAC address (not accepted in constructor)
                cc_mac = self._normalize_mac(cc_iface.get("mac_address"))
                if cc_mac:
                    new_iface.mac_address = cc_mac

                # Set speed
                cc_speed = cc_iface.get("speed")
                if cc_speed:
                    new_iface.speed = self._convert_speed_to_kbps(cc_speed)

                # Set duplex
                cc_duplex = cc_iface.get("duplex")
                if cc_duplex:
                    new_iface.duplex = self._map_duplex(cc_duplex)

                # Set mode (access/tagged/trunk)
                cc_port_mode = cc_iface.get("port_mode")
                if cc_port_mode:
                    nb_mode = self._map_port_mode(cc_port_mode)
                    if nb_mode:
                        new_iface.mode = nb_mode

                new_iface.save()
                created_count += 1

                # Create IP address if available
                ip_addr = cc_iface.get("ip_address")
                ip_mask = cc_iface.get("ip_mask")
                if ip_addr and ip_mask:
                    self._create_interface_ip(new_iface, ip_addr, ip_mask)
                    # Track this IP for overwrite mode (new interfaces won't have IPs to delete)
                    if new_iface.pk not in synced_interface_ips:
                        synced_interface_ips[new_iface.pk] = set()
                    synced_interface_ips[new_iface.pk].add(ip_addr)

        # Set LAG membership for interfaces that belong to port-channels
        lag_count = 0
        # Re-fetch interfaces to get updated list including newly created ones
        all_interfaces = {iface.name: iface for iface in device.interfaces.all()}

        for cc_iface in cc_interfaces:
            mapped_lag_name = cc_iface.get("mapped_physical_interface_name")
            iface_name = cc_iface.get("name")

            if mapped_lag_name and iface_name and iface_name in all_interfaces:
                # Find the LAG interface
                if mapped_lag_name in all_interfaces:
                    lag_iface = all_interfaces[mapped_lag_name]
                    member_iface = all_interfaces[iface_name]

                    # Only set if not already set
                    if member_iface.lag != lag_iface:
                        member_iface.lag = lag_iface
                        member_iface.save()
                        lag_count += 1

        # If overwrite_ips is enabled, delete IPs on synced interfaces that aren't in CC data
        deleted_ip_count = 0
        if overwrite_ips and synced_interface_ips:
            from dcim.models import Interface

            for iface_pk, cc_ips in synced_interface_ips.items():
                try:
                    iface = Interface.objects.get(pk=iface_pk)
                    # Get all IPs currently assigned to this interface
                    for ip in iface.ip_addresses.all():
                        ip_addr_str = str(ip.address.ip)  # Get IP without prefix
                        if ip_addr_str not in cc_ips:
                            # This IP is not in CC data - delete it
                            ip.delete()
                            deleted_ip_count += 1
                except Interface.DoesNotExist:
                    pass

        # Summary
        summary_parts = []
        if created_count:
            summary_parts.append(f"{created_count} created")
        if updated_count:
            summary_parts.append(f"{updated_count} updated")
        if renamed_count:
            summary_parts.append(f"{renamed_count} renamed (VC template)")
        if skipped_count:
            summary_parts.append(f"{skipped_count} unchanged")
        if lag_count:
            summary_parts.append(f"{lag_count} LAG members set")

        # Set parent relationships for subinterfaces (e.g., Gi1/0/1.100 -> Gi1/0/1)
        parent_count = 0
        all_interfaces = {iface.name: iface for iface in device.interfaces.all()}

        for iface in device.interfaces.filter(name__contains="."):
            # Extract parent interface name (everything before the dot)
            parent_name = iface.name.split(".")[0]
            parent_iface = all_interfaces.get(parent_name)

            if parent_iface and iface.parent != parent_iface:
                iface.parent = parent_iface
                iface.save()
                parent_count += 1

        if parent_count:
            summary_parts.append(f"{parent_count} parent relationships set")

        # Sync transceivers as InventoryItems
        if transceivers:
            transceiver_count = self._sync_transceivers(device, transceivers)
            if transceiver_count:
                summary_parts.append(f"{transceiver_count} transceivers synced")

        # Sync power supplies and network/uplink modules as InventoryItems
        psu_count, module_count = self._sync_hardware_items(device, equipment_result)
        if psu_count:
            summary_parts.append(f"{psu_count} power supplies synced")
        if module_count:
            summary_parts.append(f"{module_count} modules synced")

        if summary_parts:
            changes.append(f"Interfaces: {', '.join(summary_parts)}")
        else:
            changes.append("Interfaces: no changes")

        # Add deleted IPs to changes if any
        if deleted_ip_count:
            changes.append(f"IPs removed: {deleted_ip_count} (not in Catalyst Center)")

        # Create journal entry with CC interface data
        self._create_interface_journal(device, cc_interfaces, created_count, updated_count)

        return {"changes": changes}

    def _sync_interfaces_virtual_chassis(self, master_device, member_devices, client, device_id):
        """
        Sync interfaces from Catalyst Center to Virtual Chassis member devices.

        Physical interfaces are assigned to member devices based on the slot number
        parsed from the interface name (e.g., GigabitEthernet2/0/1 -> member 2).
        Logical interfaces (VLANs, Loopbacks, Port-channels, etc.) are assigned to
        the master device.

        Args:
            master_device: The master device of the virtual chassis
            member_devices: Dict mapping vc_position to Device objects
            client: Catalyst Center client
            device_id: CC device ID

        Returns:
            dict with "changes" list
        """
        from dcim.models import Interface

        changes = []

        # Fetch interfaces from CC
        iface_result = client.get_device_interfaces(device_id)
        if "error" in iface_result:
            changes.append(f"Interfaces: error - {iface_result['error']}")
            return {"changes": changes}

        cc_interfaces = iface_result.get("interfaces", [])
        if not cc_interfaces:
            changes.append("Interfaces: none found in CC")
            return {"changes": changes}

        # Fetch equipment/transceiver data for accurate interface type detection
        equipment_result = client.get_device_equipment(device_id)
        transceivers = equipment_result.get("transceivers", {}) if "error" not in equipment_result else {}

        # Get rename setting for VC template interfaces
        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        vc_rename = config.get("vc_rename_template_interfaces", True)

        created_count = 0
        updated_count = 0
        skipped_count = 0
        renamed_count = 0

        # Track interfaces per device for LAG membership
        device_interfaces = {dev.pk: {} for dev in member_devices.values()}

        # Pre-build interface lookups per device (avoids rebuilding per CC interface)
        device_lookups = {}
        for dev in member_devices.values():
            device_lookups[dev.pk] = self._build_interface_lookup(dev)

        for cc_iface in cc_interfaces:
            iface_name = cc_iface.get("name")
            if not iface_name:
                continue

            # Determine which device this interface belongs to
            member_num = parse_interface_stack_member(iface_name)

            if member_num is None:
                # Logical interface goes to master
                target_device = master_device
            elif member_num in member_devices:
                target_device = member_devices[member_num]
            else:
                # Interface references a member we don't have - assign to master
                logger.warning(
                    f"VC Sync - Interface {iface_name} has member_num={member_num} but member_devices only has keys {list(member_devices.keys())}. Assigning to master."
                )
                target_device = master_device

            # Map CC interface type to NetBox type, using transceiver data if available
            transceiver = transceivers.get(iface_name)
            netbox_type = self._map_interface_type(cc_iface, transceiver=transceiver)

            # Get pre-built lookup for target device
            existing_interfaces = device_lookups.get(target_device.pk, {})

            # Check if interface exists - try both original and normalized name
            normalized_name = self._normalize_interface_name(iface_name)
            nb_iface = existing_interfaces.get(iface_name) or existing_interfaces.get(normalized_name)

            if nb_iface:
                iface_updated = False

                # If matched via VC-adjusted name, optionally rename to match CC
                if nb_iface.name != iface_name and nb_iface.name != normalized_name:
                    if vc_rename:
                        nb_iface.name = iface_name
                        iface_updated = True
                        renamed_count += 1

                # Update type if different
                if nb_iface.type != netbox_type:
                    nb_iface.type = netbox_type
                    iface_updated = True

                # Update MAC if available and different
                cc_mac = self._normalize_mac(cc_iface.get("mac_address"))
                if cc_mac and str(nb_iface.mac_address).upper() != cc_mac:
                    nb_iface.mac_address = cc_mac
                    iface_updated = True

                # Update description if available
                cc_desc = cc_iface.get("description")
                if cc_desc and nb_iface.description != cc_desc:
                    nb_iface.description = cc_desc
                    iface_updated = True

                # Update MTU if available
                cc_mtu = self._convert_mtu(cc_iface.get("mtu"))
                if cc_mtu and nb_iface.mtu != cc_mtu:
                    nb_iface.mtu = cc_mtu
                    iface_updated = True

                # Update speed if available
                cc_speed = cc_iface.get("speed")
                if cc_speed:
                    speed_kbps = self._convert_speed_to_kbps(cc_speed)
                    if speed_kbps and nb_iface.speed != speed_kbps:
                        nb_iface.speed = speed_kbps
                        iface_updated = True

                # Update duplex if available
                cc_duplex = cc_iface.get("duplex")
                if cc_duplex:
                    nb_duplex = self._map_duplex(cc_duplex)
                    if nb_duplex and nb_iface.duplex != nb_duplex:
                        nb_iface.duplex = nb_duplex
                        iface_updated = True

                # Update enabled status
                admin_status = cc_iface.get("admin_status", "").upper()
                is_enabled = admin_status == "UP"
                if nb_iface.enabled != is_enabled:
                    nb_iface.enabled = is_enabled
                    iface_updated = True

                # Update mode (access/tagged/trunk) if available
                cc_port_mode = cc_iface.get("port_mode")
                if cc_port_mode:
                    nb_mode = self._map_port_mode(cc_port_mode)
                    if nb_mode and nb_iface.mode != nb_mode:
                        nb_iface.mode = nb_mode
                        iface_updated = True

                if iface_updated:
                    nb_iface.save()
                    updated_count += 1
                else:
                    skipped_count += 1

                # Sync IP address for existing interface (update mask if changed)
                ip_addr = cc_iface.get("ip_address")
                ip_mask = cc_iface.get("ip_mask")
                if ip_addr and ip_mask:
                    self._sync_interface_ip(nb_iface, ip_addr, ip_mask)

                # Track for LAG membership
                device_interfaces[target_device.pk][iface_name] = nb_iface
            else:
                # Create new interface
                admin_status = cc_iface.get("admin_status", "").upper()
                is_enabled = admin_status == "UP"

                new_iface = Interface(
                    device=target_device,
                    name=iface_name,
                    type=netbox_type,
                    description=cc_iface.get("description") or "",
                    mtu=self._convert_mtu(cc_iface.get("mtu")),
                    enabled=is_enabled,
                )

                # Set MAC address
                cc_mac = self._normalize_mac(cc_iface.get("mac_address"))
                if cc_mac:
                    new_iface.mac_address = cc_mac

                # Set speed
                cc_speed = cc_iface.get("speed")
                if cc_speed:
                    new_iface.speed = self._convert_speed_to_kbps(cc_speed)

                # Set duplex
                cc_duplex = cc_iface.get("duplex")
                if cc_duplex:
                    new_iface.duplex = self._map_duplex(cc_duplex)

                # Set mode (access/tagged/trunk)
                cc_port_mode = cc_iface.get("port_mode")
                if cc_port_mode:
                    nb_mode = self._map_port_mode(cc_port_mode)
                    if nb_mode:
                        new_iface.mode = nb_mode

                new_iface.save()
                created_count += 1

                # Track for LAG membership
                device_interfaces[target_device.pk][iface_name] = new_iface

                # Create IP address if available
                ip_addr = cc_iface.get("ip_address")
                ip_mask = cc_iface.get("ip_mask")
                if ip_addr and ip_mask:
                    self._create_interface_ip(new_iface, ip_addr, ip_mask)

        # Set LAG membership for interfaces that belong to port-channels
        # Port-channels are logical interfaces assigned to master
        lag_count = 0
        master_interfaces = {iface.name: iface for iface in master_device.interfaces.all()}

        for cc_iface in cc_interfaces:
            mapped_lag_name = cc_iface.get("mapped_physical_interface_name")
            iface_name = cc_iface.get("name")

            if mapped_lag_name and iface_name:
                # Find which device has this interface
                member_iface = None
                for dev_ifaces in device_interfaces.values():
                    if iface_name in dev_ifaces:
                        member_iface = dev_ifaces[iface_name]
                        break

                # LAG interface should be on master
                lag_iface = master_interfaces.get(mapped_lag_name)

                if member_iface and lag_iface and member_iface.lag != lag_iface:
                    member_iface.lag = lag_iface
                    member_iface.save()
                    lag_count += 1

        # Summary
        summary_parts = []
        if created_count:
            summary_parts.append(f"{created_count} created")
        if updated_count:
            summary_parts.append(f"{updated_count} updated")
        if renamed_count:
            summary_parts.append(f"{renamed_count} renamed (VC template)")
        if skipped_count:
            summary_parts.append(f"{skipped_count} unchanged")
        if lag_count:
            summary_parts.append(f"{lag_count} LAG members set")

        # Set parent relationships for subinterfaces (e.g., Gi1/0/1.100 -> Gi1/0/1)
        parent_count = 0
        for member_device in member_devices.values():
            # Build lookup of all interfaces on this device
            all_interfaces = {iface.name: iface for iface in member_device.interfaces.all()}

            for iface in member_device.interfaces.filter(name__contains="."):
                # Extract parent interface name (everything before the dot)
                parent_name = iface.name.split(".")[0]
                parent_iface = all_interfaces.get(parent_name)

                if parent_iface and iface.parent != parent_iface:
                    iface.parent = parent_iface
                    iface.save()
                    parent_count += 1

        if parent_count:
            summary_parts.append(f"{parent_count} parent relationships set")

        # Sync transceivers as InventoryItems for each member device
        if transceivers:
            transceiver_count = 0
            for member_device in member_devices.values():
                # Filter transceivers for this member's interfaces
                member_iface_names = set()
                for iface in member_device.interfaces.all():
                    member_iface_names.add(iface.name)
                    member_iface_names.add(self._normalize_interface_name(iface.name))
                member_transceivers = {
                    name: data
                    for name, data in transceivers.items()
                    if name in member_iface_names or self._normalize_interface_name(name) in member_iface_names
                }
                transceiver_count += self._sync_transceivers(member_device, member_transceivers)
            if transceiver_count:
                summary_parts.append(f"{transceiver_count} transceivers synced")

        # Sync power supplies and modules — assign to the matching stack member
        # when CC's equipment name encodes "Switch N" (e.g. "Switch 2 - Power
        # Supply A", "Switch 2 FRU Uplink Module 1"), otherwise the master.
        psu_count, module_count = self._sync_hardware_items(master_device, equipment_result, member_devices)
        if psu_count:
            summary_parts.append(f"{psu_count} power supplies synced")
        if module_count:
            summary_parts.append(f"{module_count} modules synced")

        if summary_parts:
            changes.append(f"Interfaces: {', '.join(summary_parts)}")
        else:
            changes.append("Interfaces: no changes")

        # Create journal entry on master with CC interface data
        self._create_interface_journal(master_device, cc_interfaces, created_count, updated_count)

        return {"changes": changes}

    def _create_templates_from_device(self, device_type, device):
        """
        Create InterfaceTemplates on a device type from a device's synced interfaces.

        Copies physical interfaces from the device to the device type as templates.
        Skips logical interfaces (VLANs, Loopbacks, Port-channels, etc.) since those
        vary per deployment and shouldn't be in templates.

        Only call this for newly created device types — existing types are never modified.
        """
        from dcim.models import InterfaceTemplate

        template_count = 0
        for iface in device.interfaces.all():
            # Skip logical interfaces - only template physical ones
            iface_lower = iface.name.lower()
            logical_prefixes = (
                "vlan",
                "loopback",
                "tunnel",
                "port-channel",
                "po",
                "nve",
                "bdi",
                "null",
                "management",
                "mgmt",
            )
            if any(iface_lower.startswith(prefix) for prefix in logical_prefixes):
                continue

            # Skip subinterfaces (e.g., GigabitEthernet1/0/1.100)
            if "." in iface.name:
                continue

            # Create template if it doesn't already exist
            _, created = InterfaceTemplate.objects.get_or_create(
                device_type=device_type,
                name=iface.name,
                defaults={"type": iface.type},
            )
            if created:
                template_count += 1

        return template_count

    def _create_interface_journal(self, device, cc_interfaces, created_count, updated_count):
        """Create a journal entry on the device with CC interface sync data."""
        import json

        from extras.models import JournalEntry

        try:
            # Build summary of interfaces with key fields
            interface_summary = []
            for iface in cc_interfaces[:50]:  # Limit to first 50 to avoid huge entries
                summary = {
                    "name": iface.get("name"),
                    "status": iface.get("status"),
                    "speed": iface.get("speed"),
                    "duplex": iface.get("duplex"),
                    "mac": iface.get("mac_address"),
                    "ip": iface.get("ip_address"),
                    "type": iface.get("interface_type"),
                    "port_mode": iface.get("port_mode"),
                    "vlan": iface.get("vlan_id"),
                    "poe": iface.get("poe_enabled"),
                }
                # Remove None values for cleaner output
                summary = {k: v for k, v in summary.items() if v is not None}
                interface_summary.append(summary)

            # Create journal entry
            comments = "**Catalyst Center Interface Sync**\n\n"
            comments += f"- Created: {created_count}\n"
            comments += f"- Updated: {updated_count}\n"
            comments += f"- Total from CC: {len(cc_interfaces)}\n\n"
            comments += "**Interface Data (JSON):**\n```json\n"
            comments += json.dumps(interface_summary, indent=2)
            comments += "\n```"

            if len(cc_interfaces) > 50:
                comments += f"\n\n*Note: Showing first 50 of {len(cc_interfaces)} interfaces*"

            JournalEntry.objects.create(
                assigned_object=device,
                kind="info",
                comments=comments,
            )
        except Exception as e:
            # Don't fail the sync if journal creation fails
            import logging

            logging.getLogger(__name__).warning(f"Failed to create journal entry: {e}")

    def _map_interface_type(self, cc_iface, transceiver=None):
        """Map Catalyst Center interface to NetBox interface type.

        Priority:
        1. Virtual interface detection (subinterfaces, VLANs, loopbacks, etc.)
        2. Transceiver-based detection (if available) - most accurate for SFP ports
        3. Name-based detection (interface names are definitive for port capability)
        4. Speed-based fallback

        Args:
            cc_iface: Interface data from Catalyst Center
            transceiver: Optional transceiver data dict with product_id, description
        """
        name = cc_iface.get("name", "").lower()
        iface_type = cc_iface.get("interface_type", "").lower()
        port_type = cc_iface.get("port_type", "").lower()
        speed = cc_iface.get("speed")

        # Subinterfaces (e.g., TenGigabitEthernet1/1/8.2012) are virtual
        # Check for "." followed by digits indicating a VLAN subinterface
        if re.match(r".+\.\d+$", name):
            return "virtual"

        # LAG / Port-channel
        if "port-channel" in name or name.split("/")[0] in ("po", "port-channel"):
            return "lag"

        # VLAN SVI
        if name.startswith("vlan") or (iface_type == "virtual" and "svi" in port_type):
            return "virtual"

        # Loopback
        if "loopback" in name or name.startswith("lo"):
            return "virtual"

        # Tunnel
        if "tunnel" in name:
            return "virtual"

        # Null interfaces
        if "null" in name:
            return "virtual"

        # BDI (Bridge Domain Interface)
        if name.startswith("bdi"):
            return "virtual"

        # NVE (Network Virtualization Edge)
        if name.startswith("nve"):
            return "virtual"

        # Bluetooth interfaces (IEEE 802.15.1)
        if name.startswith("bluetooth"):
            return "ieee802.15.1"

        # Helper to detect copper transceiver from product_id
        def is_copper_transceiver(xcvr):
            if not xcvr:
                return None  # Unknown
            product_id = xcvr.get("product_id", "").upper()
            description = xcvr.get("description", "").upper()
            # Copper transceivers have -T suffix (e.g., SFP-10G-T, SFP-GE-T)
            if "-T" in product_id or "BASE-T" in description or "COPPER" in description:
                return True
            # Fiber indicators: -LR, -SR, -ER, -ZR, -LRM, -LX, -SX, etc.
            fiber_indicators = ["-LR", "-SR", "-ER", "-ZR", "-LRM", "-LX", "-SX", "-CX", "-AOC"]
            if any(ind in product_id for ind in fiber_indicators):
                return False
            return None  # Can't determine

        # Name-based detection with transceiver override for media type
        # Extract the interface type prefix before any numbers
        name_prefix = re.sub(r"\d.*", "", name)  # Remove from first digit onwards

        # Check for specific high-speed interface types by name
        # These names definitively identify the port SPEED regardless of negotiated speed
        # Transceiver data determines fiber vs copper when available
        # Note: Short prefixes (hu, fo, fi, etc.) are avoided as they could be ambiguous
        # Well-established Cisco abbreviations (te, gi, fa) are kept as they're standard

        # Check transceiver for copper detection
        copper = is_copper_transceiver(transceiver)

        if name_prefix in ("hundredgigabitethernet", "hundredgige"):
            if copper:
                return "100gbase-t"  # Rare but exists
            return "100gbase-x-qsfp28"
        elif name_prefix in ("fortygigabitethernet", "fortygige"):
            if copper:
                return "40gbase-x-qsfpp"  # No common copper 40G
            return "40gbase-x-qsfpp"
        elif name_prefix in ("twentyfivegigabitethernet", "twentyfivegige"):
            if copper:
                return "25gbase-x-sfp28"  # No common copper 25G
            return "25gbase-x-sfp28"
        elif name_prefix in ("tengigabitethernet", "tengige", "te"):
            if copper:
                return "10gbase-t"
            return "10gbase-x-sfpp"
        elif name_prefix in ("fivegigabitethernet", "fivegige"):
            return "5gbase-t"  # 5G is typically copper
        elif name_prefix in ("twogigabitethernet", "twopointfivegigabitethernet", "twogige"):
            return "2.5gbase-t"  # 2.5G is typically copper
        elif name_prefix in ("gigabitethernet", "gi", "ge"):
            # GigabitEthernet could be copper or fiber SFP
            if copper is False:  # Explicitly fiber
                return "1000base-x-sfp"
            return "1000base-t"  # Default to copper for GigE
        elif name_prefix in ("fastethernet", "fa"):
            return "100base-tx"

        # For generic "ethernet" or unknown names, use speed-based detection
        if speed:
            try:
                speed_int = int(speed)
                if speed_int >= 100000000000:  # 100G+
                    return "100gbase-x-qsfp28"
                elif speed_int >= 40000000000:  # 40G
                    return "40gbase-x-qsfpp"
                elif speed_int >= 25000000000:  # 25G
                    return "25gbase-x-sfp28"
                elif speed_int >= 10000000000:  # 10G
                    return "10gbase-x-sfpp"
                elif speed_int >= 5000000000:  # 5G
                    return "5gbase-t"
                elif speed_int >= 2500000000:  # 2.5G
                    return "2.5gbase-t"
                elif speed_int >= 1000000000:  # 1G
                    return "1000base-t"
                elif speed_int >= 100000000:  # 100M
                    return "100base-tx"
                elif speed_int >= 10000000:  # 10M
                    return "10base-t"
            except (ValueError, TypeError):
                pass

        # Generic ethernet with no speed info
        if name_prefix in ("ethernet", "eth"):
            return "1000base-t"  # Default for generic "ethernet"

        # Default
        return "other"

    def _map_duplex(self, cc_duplex):
        """Map CC duplex to NetBox duplex."""
        if not cc_duplex:
            return None
        duplex_lower = cc_duplex.lower()
        if "full" in duplex_lower:
            return "full"
        elif "half" in duplex_lower:
            return "half"
        elif "auto" in duplex_lower:
            return "auto"
        return None

    def _convert_speed_to_kbps(self, speed_value):
        """
        Convert speed from Catalyst Center API to kbps (int).

        Note: Catalyst Center API returns speed in kbps (e.g., 1000000 for 1G,
        10000000 for 10G, 40000000 for 40G). We just need to convert to int.
        """
        if not speed_value:
            return None
        try:
            return int(speed_value)
        except (ValueError, TypeError):
            return None

    def _convert_mtu(self, mtu_value):
        """Convert MTU to integer, handling string values from CC API."""
        if not mtu_value:
            return None
        try:
            return int(mtu_value)
        except (ValueError, TypeError):
            return None

    def _normalize_interface_name(self, name):
        """
        Normalize Cisco interface name from abbreviated to full form.

        Cisco devices may report abbreviated interface names (Lo0, Gi1/0/1)
        while NetBox may have full names (Loopback0, GigabitEthernet1/0/1).
        This normalizes to the full form for consistent matching.

        User-configured mappings from `interface_name_map` are checked first,
        then built-in abbreviation patterns are applied.
        """
        if not name:
            return name

        import re

        # Check user-configured interface name mappings first
        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        user_map = config.get("interface_name_map", {})
        if user_map:
            # Sort by key length descending so longer prefixes match first
            for prefix, full_name in sorted(user_map.items(), key=lambda x: len(x[0]), reverse=True):
                pattern = rf"^{re.escape(prefix)}(\d)"
                if re.match(pattern, name, re.IGNORECASE):
                    return re.sub(pattern, rf"{full_name}\1", name, flags=re.IGNORECASE)

        # Built-in map of abbreviated prefixes to full names
        # Order matters - check longer prefixes first
        prefix_map = [
            (r"^TwentyFiveGigE(\d)", r"TwentyFiveGigabitEthernet\1"),
            (r"^HundredGigE(\d)", r"HundredGigabitEthernet\1"),
            (r"^FortyGigE(\d)", r"FortyGigabitEthernet\1"),
            (r"^Twe(\d)", r"TwentyFiveGigabitEthernet\1"),
            (r"^Hu(\d)", r"HundredGigabitEthernet\1"),
            (r"^Fo(\d)", r"FortyGigabitEthernet\1"),
            (r"^Tw(\d)", r"TwoGigabitEthernet\1"),
            (r"^Te(\d)", r"TenGigabitEthernet\1"),
            (r"^Gi(\d)", r"GigabitEthernet\1"),
            (r"^GE(\d)", r"GigabitEthernet\1"),
            (r"^Fa(\d)", r"FastEthernet\1"),
            (r"^Eth(\d)", r"Ethernet\1"),
            (r"^Lo(\d)", r"Loopback\1"),
            (r"^Vl(\d)", r"Vlan\1"),
            (r"^Po(\d)", r"Port-channel\1"),
            (r"^Tu(\d)", r"Tunnel\1"),
            (r"^Nv(\d)", r"nve\1"),
            (r"^mgmt(\d)", r"mgmt\1"),
            (r"^e(\d)", r"Ethernet\1"),
        ]

        for pattern, replacement in prefix_map:
            if re.match(pattern, name, re.IGNORECASE):
                return re.sub(pattern, replacement, name, flags=re.IGNORECASE)

        return name

    def _adjust_interface_member_number(self, name, vc_position):
        """
        Adjust interface name member/slot number to match VC position.

        Device type templates use fixed numbering (e.g., GigabitEthernet1/0/1)
        but CC returns member-specific names (e.g., GigabitEthernet2/0/1 for member 2).

        This returns the adjusted name if the member number differs from vc_position,
        or None if the name doesn't match the pattern or already has the right number.
        """
        if not name:
            return None
        match = re.match(r"^([A-Za-z-]+)(\d+)(/.+)$", name)
        if match:
            prefix, current_member, suffix = match.groups()
            if int(current_member) != vc_position:
                return f"{prefix}{vc_position}{suffix}"
        return None

    def _build_interface_lookup(self, device):
        """
        Build interface name lookup dict with all name variants for matching.

        Returns a dict mapping interface name variants to Interface objects.
        Includes: original name, normalized name, and VC-adjusted name (for VC members
        with device types that have interface templates).
        """
        lookup = {}
        for iface in device.interfaces.all():
            # Original name
            lookup[iface.name] = iface
            # Normalized name (abbreviated -> full)
            normalized = self._normalize_interface_name(iface.name)
            if normalized != iface.name:
                lookup[normalized] = iface

        # For VC members with template-created interfaces, also map adjusted names
        if device.virtual_chassis and device.vc_position:
            has_templates = device.device_type.interfacetemplates.exists()
            if has_templates:
                for iface in device.interfaces.all():
                    adjusted = self._adjust_interface_member_number(iface.name, device.vc_position)
                    if adjusted:
                        lookup[adjusted] = iface
                    # Also try normalized + adjusted
                    normalized = self._normalize_interface_name(iface.name)
                    if normalized != iface.name:
                        adj_norm = self._adjust_interface_member_number(normalized, device.vc_position)
                        if adj_norm:
                            lookup[adj_norm] = iface

        return lookup

    def _normalize_mac(self, mac_address):
        """Normalize MAC address to NetBox format (AA:BB:CC:DD:EE:FF)."""
        if not mac_address:
            return None
        # Remove common separators and convert to uppercase
        cleaned = mac_address.upper().replace(":", "").replace("-", "").replace(".", "")
        if len(cleaned) != 12:
            return None
        # Format as AA:BB:CC:DD:EE:FF
        return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))

    def _map_port_mode(self, cc_port_mode):
        """
        Map CC port mode to NetBox interface mode.

        CC portMode: "access", "trunk", "routed", "dynamic auto", "dynamic desirable", etc.
        NetBox mode: "access", "tagged", "tagged-all"
        """
        if not cc_port_mode:
            return None

        mode_lower = cc_port_mode.lower()

        if mode_lower == "access":
            return "access"
        elif mode_lower == "trunk":
            return "tagged"
        elif mode_lower in ("routed", "layer3"):
            # L3 routed interfaces don't have a VLAN mode in NetBox
            return None
        elif "dynamic" in mode_lower:
            # Dynamic modes - could be either, default to tagged
            return "tagged"

        return None

    def _create_interface_ip(self, interface, ip_addr, ip_mask):
        """Create IP address and assign to interface (for new interfaces)."""
        self._sync_interface_ip(interface, ip_addr, ip_mask)

    def _sync_interface_ip(self, interface, ip_addr, ip_mask):
        """
        Sync IP address on interface - create or update as needed.

        If the IP already exists on this interface with a different prefix,
        update the prefix. If it exists elsewhere, reassign it. If it doesn't
        exist, create it.
        """
        import netaddr

        # Convert subnet mask to prefix length
        prefix_len = self._mask_to_prefix(ip_mask)
        if not prefix_len:
            return

        ip_with_prefix = f"{ip_addr}/{prefix_len}"

        # First check if this exact IP (with same prefix) already exists
        existing_ip = IPAddress.objects.filter(address=ip_with_prefix).first()
        if existing_ip:
            # Update assignment if not already assigned to this interface
            if existing_ip.assigned_object != interface:
                existing_ip.assigned_object = interface
                existing_ip.save()
            return

        # Check if the same IP address exists with a different prefix on this interface
        # NetBox stores IPs as network objects, so we need to find by the IP part
        for iface_ip in interface.ip_addresses.all():
            # Compare the IP address part (without prefix)
            if str(iface_ip.address.ip) == ip_addr:
                # Same IP, different prefix - update the prefix
                old_prefix = iface_ip.address.prefixlen
                if old_prefix != prefix_len:
                    # Update the address with new prefix
                    iface_ip.address = netaddr.IPNetwork(ip_with_prefix)
                    iface_ip.save()
                return

        # Check if IP exists elsewhere (different interface or unassigned)
        # Search for any IP that matches the address regardless of prefix
        for existing in IPAddress.objects.filter(address__startswith=f"{ip_addr}/"):
            if str(existing.address.ip) == ip_addr:
                # Found it - update prefix and reassign
                existing.address = netaddr.IPNetwork(ip_with_prefix)
                existing.assigned_object = interface
                existing.save()
                return

        # IP doesn't exist at all - create new
        new_ip = IPAddress(
            address=ip_with_prefix,
            assigned_object=interface,
            description="Synced from Catalyst Center",
        )
        new_ip.save()

    def _mask_to_prefix(self, mask):
        """Convert subnet mask to prefix length."""
        if not mask:
            return None
        try:
            # Count the number of 1 bits in the mask
            octets = mask.split(".")
            if len(octets) != 4:
                return None
            binary = "".join(format(int(octet), "08b") for octet in octets)
            return binary.count("1")
        except (ValueError, AttributeError):
            return None

    def _sync_transceivers(self, device, transceivers):
        """
        Sync transceiver data as InventoryItems linked to interfaces.

        Creates or updates InventoryItems for each transceiver, with the interface
        as the component. This allows tracking SFP modules (part number, serial,
        manufacturer) in NetBox.

        Args:
            device: The NetBox device
            transceivers: Dict mapping interface names to transceiver data
                         e.g. {"TenGigabitEthernet1/1/8": {"product_id": "SFP-10G-LR", ...}}

        Returns:
            int: Number of transceivers synced (created + updated)
        """
        if not transceivers:
            return 0

        from dcim.models import Interface

        interface_ct = ContentType.objects.get_for_model(Interface)
        synced_count = 0

        # Build lookup of all interfaces on this device. CC equipment names use
        # short forms (TwentyFiveGigE1/0/6) while NetBox may hold the full form
        # (TwentyFiveGigabitEthernet1/0/6), so index normalized names too.
        interfaces_by_name = {}
        for iface in device.interfaces.all():
            interfaces_by_name[iface.name] = iface
            interfaces_by_name.setdefault(self._normalize_interface_name(iface.name), iface)

        # Map CC manufacturer names to normalized names
        manufacturer_cache = {}

        for iface_name, xcvr_data in transceivers.items():
            interface = interfaces_by_name.get(iface_name) or interfaces_by_name.get(
                self._normalize_interface_name(iface_name)
            )
            if not interface:
                continue

            product_id = xcvr_data.get("product_id", "")
            serial = xcvr_data.get("serial_number", "")
            mfg_name = xcvr_data.get("manufacturer", "")
            description = xcvr_data.get("description", "")

            if not product_id:
                continue

            # Get or create manufacturer
            manufacturer = None
            if mfg_name:
                # Normalize manufacturer name (CISCO-AVAGO -> Cisco, FS -> FS)
                normalized_mfg = mfg_name.split("-")[0].title() if "-" in mfg_name else mfg_name
                if normalized_mfg not in manufacturer_cache:
                    mfg_slug = make_slug(normalized_mfg)
                    manufacturer, _ = Manufacturer.objects.get_or_create(
                        slug=mfg_slug, defaults={"name": normalized_mfg}
                    )
                    manufacturer_cache[normalized_mfg] = manufacturer
                else:
                    manufacturer = manufacturer_cache[normalized_mfg]

            # Check for existing InventoryItem on this interface
            existing = InventoryItem.objects.filter(
                device=device, component_type=interface_ct, component_id=interface.id
            ).first()

            if existing:
                # Update if changed
                updated = False
                if existing.part_id != product_id:
                    existing.part_id = product_id
                    updated = True
                if serial and existing.serial != serial:
                    existing.serial = serial
                    updated = True
                if manufacturer and existing.manufacturer != manufacturer:
                    existing.manufacturer = manufacturer
                    updated = True
                if description and existing.description != description:
                    existing.description = description
                    updated = True
                if updated:
                    existing.save()
                    synced_count += 1
            else:
                # Create new InventoryItem
                inv_item = InventoryItem(
                    device=device,
                    name=product_id,
                    component_type=interface_ct,
                    component_id=interface.id,
                    manufacturer=manufacturer,
                    part_id=product_id,
                    serial=serial or "",
                    description=description or "",
                    discovered=True,  # Mark as auto-discovered
                )
                inv_item.save()
                synced_count += 1

        return synced_count

    def _sync_hardware_items(self, device, equipment_result, member_devices=None, kinds=("power_supplies", "modules")):
        """
        Sync power supplies and network/uplink modules as InventoryItems.

        For a virtual chassis, items are placed on the stack member encoded in
        CC's "Switch N ..." equipment name, falling back to ``device``.

        Returns:
            tuple: (psu_count, module_count) created or updated.
        """
        if not equipment_result or "error" in equipment_result:
            return 0, 0
        counts = []
        for key in ("power_supplies", "modules"):
            if key not in kinds:
                counts.append(0)
                continue
            buckets = {}
            for item in equipment_result.get(key, []):
                target = (member_devices or {}).get(item.get("stack_member")) or device
                buckets.setdefault(target.pk, (target, []))[1].append(item)
            counts.append(sum(self._sync_power_supplies(t, items) for t, items in buckets.values()))
        return counts[0], counts[1]

    def _sync_power_supplies(self, device, power_supplies):
        """
        Sync power-supply entries as device-level InventoryItems.

        Args:
            device: The NetBox device
            power_supplies: List of PSU dicts from
                ``CatalystCenterClient.get_device_equipment()``. Each dict has:
                name, description, product_id, vendor_type, manufacturer,
                serial_number, stack_member.

        Returns:
            int: Number of PSUs created or updated.

        Idempotent: matched on (device, name). Re-running on an unchanged
        device is a no-op.
        """
        if not power_supplies:
            return 0

        synced_count = 0
        manufacturer_cache = {}

        for psu in power_supplies:
            name = psu.get("name") or ""
            product_id = psu.get("product_id") or ""
            serial = psu.get("serial_number") or ""
            mfg_name = psu.get("manufacturer") or "Cisco"  # CC often leaves this blank
            description = psu.get("description") or ""

            # Need at least a name to anchor the InventoryItem.
            if not name:
                continue
            # Skip empty PSU slots — CC reports the bay even when no power
            # supply is installed in it. We only care about populated bays.
            if not (product_id or serial):
                continue

            # Manufacturer (normalize CC's "CISCO-AVAGO" style to "Cisco")
            manufacturer = None
            if mfg_name:
                normalized_mfg = mfg_name.split("-")[0].title() if "-" in mfg_name else mfg_name
                if normalized_mfg not in manufacturer_cache:
                    mfg_slug = make_slug(normalized_mfg)
                    manufacturer, _ = Manufacturer.objects.get_or_create(
                        slug=mfg_slug, defaults={"name": normalized_mfg}
                    )
                    manufacturer_cache[normalized_mfg] = manufacturer
                else:
                    manufacturer = manufacturer_cache[normalized_mfg]

            existing = InventoryItem.objects.filter(device=device, name=name).first()
            if existing:
                updated = False
                if product_id and existing.part_id != product_id:
                    existing.part_id = product_id
                    updated = True
                if serial and existing.serial != serial:
                    existing.serial = serial
                    updated = True
                if manufacturer and existing.manufacturer != manufacturer:
                    existing.manufacturer = manufacturer
                    updated = True
                if description and existing.description != description:
                    existing.description = description
                    updated = True
                if updated:
                    existing.save()
                    synced_count += 1
            else:
                inv_item = InventoryItem(
                    device=device,
                    name=name,
                    manufacturer=manufacturer,
                    part_id=product_id,
                    serial=serial,
                    description=description,
                    discovered=True,
                )
                inv_item.save()
                synced_count += 1

        return synced_count

    def _sync_poe(self, device, client, device_id):
        """
        Sync POE data from Catalyst Center to NetBox interfaces.

        This requires a separate API call to get POE details.
        Updates poe_mode and poe_type on matching interfaces.

        Returns dict with "changes" list.
        """
        changes = []

        # Fetch POE details from CC
        poe_result = client.get_device_poe_detail(device_id)
        if "error" in poe_result:
            changes.append(f"POE: error - {poe_result['error']}")
            return {"changes": changes}

        poe_interfaces = poe_result.get("poe_interfaces", [])
        if not poe_interfaces:
            changes.append("POE: no POE ports found")
            return {"changes": changes}

        # For VC members, filter POE interfaces to only those belonging to this member
        if device.virtual_chassis and device.vc_position:
            member_num = device.vc_position
            filtered_poe = []
            for poe_data in poe_interfaces:
                iface_name = poe_data.get("interface_name", "")
                slot_num = parse_interface_stack_member(iface_name)
                if slot_num == member_num:
                    filtered_poe.append(poe_data)
            poe_interfaces = filtered_poe

        # Get existing interfaces on device by name
        existing_interfaces = {iface.name: iface for iface in device.interfaces.all()}

        updated_count = 0
        skipped_count = 0
        interfaces_to_update = []

        for poe_data in poe_interfaces:
            iface_name = poe_data.get("interface_name")
            if not iface_name or iface_name not in existing_interfaces:
                skipped_count += 1
                continue

            nb_iface = existing_interfaces[iface_name]
            iface_updated = False

            # If a port appears in the POE API response, it's a POE-capable port
            # Set poe_mode to PSE (Power Sourcing Equipment) for all switch POE ports
            new_poe_mode = "pse"
            if nb_iface.poe_mode != new_poe_mode:
                nb_iface.poe_mode = new_poe_mode
                iface_updated = True

            # Map IEEE class to NetBox poe_type
            # CC ieee_class: "class0", "class1", "class2", "class3", "class4", "class5", "class6", etc.
            # NetBox poe_type: "type1-ieee802.3af", "type2-ieee802.3at", "type3-ieee802.3bt", "type4-ieee802.3bt"
            ieee_class = (poe_data.get("ieee_class") or "").lower()
            four_pair = poe_data.get("four_pair_enabled") or False
            max_port_power = poe_data.get("max_port_power")

            poe_type = None
            if ieee_class:
                # If device is connected, use IEEE class (most accurate)
                poe_type = self._map_poe_type(ieee_class, four_pair)
            elif max_port_power and not nb_iface.poe_type:
                # Fallback: derive from max port power (port capability) if not already set
                poe_type = self._map_poe_type_from_power(max_port_power)

            if poe_type and nb_iface.poe_type != poe_type:
                nb_iface.poe_type = poe_type
                iface_updated = True

            if iface_updated:
                interfaces_to_update.append(nb_iface)
                updated_count += 1
            else:
                skipped_count += 1

        # Bulk update all interfaces in a single database query
        if interfaces_to_update:
            from dcim.models import Interface

            Interface.objects.bulk_update(interfaces_to_update, ["poe_mode", "poe_type"])

        # Summary
        summary_parts = []
        if updated_count:
            summary_parts.append(f"{updated_count} updated")
        if skipped_count:
            summary_parts.append(f"{skipped_count} unchanged/skipped")

        if summary_parts:
            changes.append(f"POE: {', '.join(summary_parts)}")
        else:
            changes.append("POE: no changes")

        # Create journal entry with POE data
        self._create_poe_journal(device, poe_interfaces, updated_count)

        return {"changes": changes}

    def _map_poe_type(self, ieee_class, four_pair=False):
        """
        Map IEEE class to NetBox POE type.

        IEEE 802.3af (Type 1): class0-3, up to 15.4W
        IEEE 802.3at (Type 2): class4, up to 30W
        IEEE 802.3bt (Type 3): class5-6, up to 60W, 4-pair
        IEEE 802.3bt (Type 4): class7-8, up to 90-100W, 4-pair
        """
        ieee_class = ieee_class.lower().replace("class", "")

        try:
            class_num = int(ieee_class)
        except ValueError:
            return None

        if class_num <= 3:
            return "type1-ieee802.3af"
        elif class_num == 4:
            return "type2-ieee802.3at"
        elif class_num in (5, 6):
            return "type3-ieee802.3bt"
        elif class_num >= 7:
            return "type4-ieee802.3bt"

        return None

    def _map_poe_type_from_power(self, max_power):
        """
        Map max port power (watts) to NetBox POE type.

        Used as fallback when no device is connected (no ieee_class).
        This indicates the port's capability, not current delivery.

        Power thresholds:
        - Up to 15.4W: Type 1 (802.3af)
        - Up to 30W: Type 2 (802.3at / PoE+)
        - Up to 60W: Type 3 (802.3bt / PoE++)
        - Up to 90-100W: Type 4 (802.3bt / PoE++)
        """
        try:
            power = float(max_power)
        except (ValueError, TypeError):
            return None

        if power <= 15.4:
            return "type1-ieee802.3af"
        elif power <= 30:
            return "type2-ieee802.3at"
        elif power <= 60:
            return "type3-ieee802.3bt"
        elif power > 60:
            return "type4-ieee802.3bt"

        return None

    def _create_poe_journal(self, device, poe_interfaces, updated_count):
        """Create a journal entry on the device with POE sync data."""
        import json

        from extras.models import JournalEntry

        try:
            # Build summary of POE interfaces
            poe_summary = []
            for poe in poe_interfaces[:50]:  # Limit to first 50
                summary = {
                    "interface": poe.get("interface_name"),
                    "status": poe.get("poe_oper_status"),
                    "ieee_class": poe.get("ieee_class"),
                    "max_power": poe.get("max_port_power"),
                    "allocated": poe.get("allocated_power"),
                    "drawn": poe.get("port_power_drawn"),
                    "pd_type": poe.get("pd_device_type"),
                }
                # Remove None values
                summary = {k: v for k, v in summary.items() if v is not None}
                if summary.get("interface"):  # Only include if has interface name
                    poe_summary.append(summary)

            if not poe_summary:
                return

            # Create journal entry
            comments = "**Catalyst Center POE Sync**\n\n"
            comments += f"- Updated: {updated_count}\n"
            comments += f"- Total POE ports: {len(poe_interfaces)}\n\n"
            comments += "**POE Data (JSON):**\n```json\n"
            comments += json.dumps(poe_summary, indent=2)
            comments += "\n```"

            if len(poe_interfaces) > 50:
                comments += f"\n\n*Note: Showing first 50 of {len(poe_interfaces)} POE ports*"

            JournalEntry.objects.create(
                assigned_object=device,
                kind="info",
                comments=comments,
            )
        except Exception as e:
            import logging

            logging.getLogger(__name__).warning(f"Failed to create POE journal entry: {e}")


def sync_device(device, client, fields, **kwargs):
    """Sync ``fields`` from Catalyst Center onto ``device``. See DeviceSyncer.sync for kwargs."""
    return DeviceSyncer().sync(device, client, set(fields), **kwargs)


# --- Auto sync ---------------------------------------------------------------


def mark_imported(device, dnac_device):
    """Stamp CC custom fields on a device created from Catalyst Center and opt it into auto sync.

    Does not save. An explicit CC Auto Sync opt-out (False) is kept."""
    from django.utils import timezone

    from .autosync_logic import should_enable_flag

    device.custom_field_data["cc_device_id"] = dnac_device.get("device_id", "")
    device.custom_field_data["cc_series"] = dnac_device.get("series", "")
    device.custom_field_data["cc_role"] = dnac_device.get("role", "")
    device.custom_field_data["cc_last_sync"] = timezone.now().isoformat()
    if should_enable_flag(device.custom_field_data.get("cc_auto_sync")):
        device.custom_field_data["cc_auto_sync"] = True


def plugin_settings():
    return settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})


def auto_sync_fields():
    """Configured auto-sync fields, minus any that are manual-only (logged)."""
    from .autosync_logic import clean_fields

    kept, rejected = clean_fields(plugin_settings().get("auto_sync_fields"))
    if rejected:
        logger.warning(f"auto_sync_fields: ignoring manual-only fields {rejected}")
    return kept


def sync_user(user=None):
    """The user changes are logged as: the one who started the run, else the `sync_user` setting."""
    if user is not None and getattr(user, "is_authenticated", False):
        return user
    username = plugin_settings().get("sync_user")
    if not username:
        return None
    from users.models import User

    return User.objects.filter(username=username).first()


def tracking(user):
    """event_tracking for `user` (changelog); without a user changes are made but not logged."""
    import uuid
    from contextlib import nullcontext

    from django.test import RequestFactory

    if user is None:
        logger.warning("No sync_user configured: Catalyst Center auto-sync changes are not change-logged")
        return nullcontext()
    from netbox.context_managers import event_tracking

    request = RequestFactory().get("/")
    request.user = user
    request.id = uuid.uuid4()
    return event_tracking(request)


def run_auto_sync(user=None, log=None, client=None):
    """
    Sync every device flagged CC Auto Sync from Catalyst Center (one way), matching by CC device ID.

    Returns the run report (see autosync_logic.summarize) plus "fields". Raises RuntimeError when
    Catalyst Center is not configured or unreachable, before touching any device.
    """
    from dcim.models import Device
    from django.db import transaction

    from .autosync_logic import group_by_cc_id, missing_cc_id, summarize
    from .catalyst_client import get_client

    log = log or logger
    fields = auto_sync_fields()
    who = sync_user(user)
    if who is None:
        raise RuntimeError(
            "No sync_user configured: set PLUGINS_CONFIG sync_user so auto-sync changes are change-logged"
        )
    client = client or get_client()
    if client is None:
        raise RuntimeError("Catalyst Center not configured")
    conn = client.test_connection()
    if not conn.get("success"):
        raise RuntimeError(f"Catalyst Center unreachable: {conn.get('error', 'unknown error')}")

    devices = {
        d.pk: d
        for d in Device.objects.filter(custom_field_data__cc_auto_sync=True).select_related(
            "primary_ip4", "primary_ip6", "platform", "device_type", "virtual_chassis"
        )
        if get_device_lookup_method(d)[0] == "network_device"
    }
    rows = [
        {
            "id": d.pk,
            "cc_id": (d.custom_field_data.get("cc_device_id") or "").strip(),
            "vc_id": d.virtual_chassis_id,
            "is_vc_master": bool(d.virtual_chassis and d.virtual_chassis.master_id == d.pk),
        }
        for d in devices.values()
    ]
    kept, dups, vc_members = group_by_cc_id(rows)
    results = [
        {"id": r["id"], "name": devices[r["id"]].name, "status": "duplicate_cc_id", "changes": ["CC ID shared"]}
        for r in dups
    ] + [
        {"id": r["id"], "name": devices[r["id"]].name, "status": "no_cc_id", "changes": ["no CC ID — run manual sync"]}
        for r in missing_cc_id(rows)
    ]

    def _fresh(pk):
        """Re-read a device inside its transaction so edits made since the run started are kept."""
        d = Device.objects.select_for_update(of=("self",)).select_related("primary_ip4", "virtual_chassis").get(pk=pk)
        return d if d.custom_field_data.get("cc_auto_sync") is True else None

    for row in kept:
        entry = {"id": row["id"], "name": devices[row["id"]].name, "status": "unchanged", "changes": []}
        try:
            data = client.get_network_device_by_id(row["cc_id"])
            if data.get("not_found"):
                entry.update(status="not_found", changes=[data["error"]])
            elif "error" in data:
                entry.update(status="error", changes=[data["error"]])
            else:
                changes, changed = [], False
                with transaction.atomic(), tracking(who):
                    device = _fresh(row["id"])
                    if device is not None:
                        result = sync_device(
                            device,
                            client,
                            fields,
                            dnac_data=data,
                            allow_ip_create=False,
                            hardware_kinds=("power_supplies",),
                        )
                        changes, changed = list(result.changes), result.changed
                        # Stack members share the stack's CC record: give each its own serial
                        if "serial" in fields:
                            for member_row in vc_members.get(row["id"], []):
                                member = _fresh(member_row["id"])
                                if member is None:
                                    continue
                                m = sync_device(member, client, {"serial"}, dnac_data=data, allow_ip_create=False)
                                changes += [f"{member.name}: {c}" for c in m.changes]
                                changed = changed or m.changed
                if changed:
                    # Report what changed, not the bookkeeping lines manual sync also shows
                    shown = [c for c in changes if "cc_last_sync" not in c and not c.endswith("no changes")]
                    entry.update(status="changed", changes=shown)
                else:
                    # Keep notes like "needs manual sync" visible even when nothing changed
                    notes = [c for c in changes if "needs manual sync" in c or "error" in c]
                    if notes:
                        entry.update(status="skipped", changes=notes)
        except Exception as e:  # one bad device must not stop the run
            log.exception(f"Auto sync failed for {entry['name']}")
            entry.update(status="error", changes=[str(e)])
        results.append(entry)

    report = summarize(results)
    report["fields"] = fields
    log.info(
        f"Auto sync: {report['devices']} devices, {report['changed']} changed, "
        f"{report['not_found']} not in CC, {report['errors']} errors"
    )
    return report
