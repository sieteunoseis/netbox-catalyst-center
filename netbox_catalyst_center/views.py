"""
Views for NetBox Catalyst Center Plugin

Registers custom tabs on Device detail views to show Catalyst Center client info.
Also supports netbox-endpoints plugin for endpoint tabs (if installed).
Provides settings configuration UI.
"""

import difflib
import logging
import re

from dcim.models import Device, Manufacturer

# Check if netbox_endpoints plugin is installed
try:
    from netbox_endpoints.models import Endpoint

    ENDPOINTS_PLUGIN_INSTALLED = True
except ImportError:
    Endpoint = None
    ENDPOINTS_PLUGIN_INSTALLED = False
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.db.models import Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.template.loader import render_to_string
from django.views import View
from ipam.models import IPAddress
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .catalyst_client import get_client
from .forms import CatalystCenterSettingsForm
from .permissions import PLUGIN_CONFIGURE_PERM, plugin_perms, tab_perm
from .sync import (  # noqa: F401  (re-exported: other modules import these from views)
    DeviceSyncer,
    apply_stack_priorities,
    get_device_lookup_method,
    get_device_mac,
    is_valid_mac,
    is_virtual_chassis_enabled,
    mark_imported,
    parse_interface_stack_member,
    resolve_device_type,
    resolve_software_type,
    stack_priority_map,
)

logger = logging.getLogger(__name__)

# Tab order on object pages; override with PLUGINS_CONFIG["netbox_catalyst_center"]["tab_weight"]
TAB_WEIGHT = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {}).get("tab_weight", 9001)


def should_show_catalyst_tab(device):
    """
    Determine if the Catalyst Center tab should be visible for this device.

    Shows tab if device matches any configured device_mapping and has
    the required data for the lookup method.
    """
    lookup_method, has_data = get_device_lookup_method(device)
    return lookup_method is not None and has_data


def get_endpoint_lookup_method(endpoint):
    """
    Determine the lookup method for an endpoint based on configured mappings.

    Endpoints always use MAC address lookup since they're wireless/wired clients.
    The endpoint_mappings config controls which endpoint types show the tab.

    Returns:
        tuple: (lookup_method, has_required_data)
    """
    if not ENDPOINTS_PLUGIN_INSTALLED:
        return None, False

    if not endpoint.mac_address:
        return None, False

    if not endpoint.endpoint_type:
        return None, False

    config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
    mappings = config.get("endpoint_mappings", [])

    # If no mappings configured, show for all endpoints with MAC address
    if not mappings:
        return "mac", True

    # Get endpoint info for matching
    manufacturer = endpoint.endpoint_type.manufacturer
    manufacturer_name = manufacturer.name.lower() if manufacturer else ""
    endpoint_type_model = endpoint.endpoint_type.model.lower() if endpoint.endpoint_type.model else ""

    # Check if endpoint matches any mapping
    for mapping in mappings:
        mfr_pattern = mapping.get("manufacturer", "").lower()
        type_pattern = mapping.get("endpoint_type", "").lower()

        # Check manufacturer match
        if mfr_pattern:
            if not re.search(mfr_pattern, manufacturer_name, re.IGNORECASE):
                continue

        # Check endpoint type match (if specified)
        if type_pattern:
            if not re.search(type_pattern, endpoint_type_model, re.IGNORECASE):
                continue

        # Mapping matched - endpoints always use MAC lookup
        return "mac", True

    # No matching mapping found
    return None, False


def should_show_catalyst_tab_endpoint(endpoint):
    """
    Determine if the Catalyst Center tab should be visible for this endpoint.

    Shows tab if endpoint matches configured endpoint_mappings (or if no mappings,
    shows for all endpoints with MAC address).
    """
    if not ENDPOINTS_PLUGIN_INSTALLED:
        return False
    lookup_method, has_data = get_endpoint_lookup_method(endpoint)
    return lookup_method is not None and has_data


@register_model_view(Device, name="catalyst_center", path="catalyst-center")
class DeviceCatalystCenterView(generic.ObjectView):
    """Display Catalyst Center client details for a Device with async loading."""

    queryset = Device.objects.all()
    template_name = "netbox_catalyst_center/device_tab.html"

    tab = ViewTab(
        label="Cisco Catalyst Center",
        weight=TAB_WEIGHT,
        permission=tab_perm("dcim.view_device"),
        hide_if_empty=False,
        visible=should_show_catalyst_tab,
    )

    def get(self, request, pk):
        """Render initial tab with loading spinner - content loads via htmx."""
        device = Device.objects.get(pk=pk)
        return render(
            request,
            self.template_name,
            {
                "object": device,
                "tab": self.tab,
                "loading": True,
            },
        )


def _device_auto_sync_status(device):
    """CC Auto Sync flag, last finished auto-sync run, and last change for the device tab."""
    from core.choices import JobStatusChoices
    from core.models import Job

    on = bool(device.custom_field_data.get("cc_auto_sync"))
    last = None
    if on:
        last = (
            Job.objects.filter(
                name="Catalyst Center auto sync",
                object_id__isnull=True,
                status=JobStatusChoices.STATUS_COMPLETED,
            )
            .order_by("-completed")
            .values_list("completed", flat=True)
            .first()
        )
    from django.utils.dateparse import parse_datetime

    changed = device.custom_field_data.get("cc_last_sync")
    return {"on": on, "last_checked": last, "last_changed": parse_datetime(changed) if changed else None}


class DeviceCatalystCenterContentView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """HTMX endpoint that returns Catalyst Center content for async loading."""

    permission_required = plugin_perms("dcim.view_device")

    def get(self, request, pk):
        """Fetch Catalyst Center data and return HTML content."""
        device = (
            Device.objects.select_related("device_type__manufacturer", "platform", "primary_ip4", "primary_ip6")
            .prefetch_related("interfaces")
            .get(pk=pk)
        )

        client = get_client()
        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})

        client_data = {}
        error = None

        if not client:
            error = "Catalyst Center not configured. Please configure the plugin in NetBox settings."
        else:
            # Determine lookup method based on device_mappings config
            lookup_method, has_data = get_device_lookup_method(device)

            if lookup_method == "network_device":
                # Network device lookup - tries IP first (most reliable), then hostname
                management_ip = None
                if device.primary_ip4:
                    management_ip = str(device.primary_ip4.address.ip)
                elif device.primary_ip6:
                    management_ip = str(device.primary_ip6.address.ip)

                # Use VC name for virtual chassis members (original hostname)
                lookup_hostname = device.virtual_chassis.name if device.virtual_chassis else device.name
                client_data = client.get_network_device(lookup_hostname, management_ip=management_ip)
                if "error" in client_data:
                    error = client_data.get("error")
                    client_data = {}
                else:
                    # Fetch additional data if we have a device_id
                    device_id = client_data.get("device_id")
                    if device_id:
                        # Get compliance status
                        compliance_data = client.get_device_compliance(device_id)
                        if "error" not in compliance_data:
                            client_data["compliance"] = compliance_data

                        # Get security advisories
                        advisory_data = client.get_device_security_advisories(device_id)
                        if "error" not in advisory_data:
                            client_data["advisories"] = advisory_data
            elif lookup_method == "client":
                # Wireless client - look up by MAC address
                mac_address = get_device_mac(device)
                if mac_address:
                    client_data = client.get_client_detail(mac_address)
                    if "error" in client_data:
                        error = client_data.get("error")
                        client_data = {}
                else:
                    error = "No MAC address found on device interfaces."
            else:
                # No matching device_mapping found
                error = (
                    "This device doesn't match any configured device_mappings. "
                    "Configure device_mappings in the plugin settings to enable lookups."
                )

        # For VC members, extract the member-specific serial for sync comparison
        if client_data and client_data.get("serial_number") and device.virtual_chassis and device.vc_position:
            serial_list = [s.strip() for s in client_data["serial_number"].split(",") if s.strip()]
            if device.vc_position <= len(serial_list):
                client_data["sync_serial_number"] = serial_list[device.vc_position - 1]
            else:
                client_data["sync_serial_number"] = client_data["serial_number"]
        elif client_data and client_data.get("serial_number"):
            # Non-VC device uses full serial
            client_data["sync_serial_number"] = client_data["serial_number"]

        # Get Catalyst Center URL for external links
        catalyst_url = config.get("catalyst_center_url", "").rstrip("/")

        # Choose template based on data type or lookup method (for error states)
        if client_data.get("is_network_device") or lookup_method == "network_device":
            template = "netbox_catalyst_center/network_device_tab_content.html"
        else:
            template = "netbox_catalyst_center/client_tab_content.html"

        return HttpResponse(
            render_to_string(
                template,
                {
                    "object": device,
                    "client_data": client_data,
                    "error": error,
                    "catalyst_url": catalyst_url,
                    "auto_sync": _device_auto_sync_status(device),
                },
                request=request,
            )
        )


# Endpoint views - only registered if netbox_endpoints plugin is installed
if ENDPOINTS_PLUGIN_INSTALLED:

    @register_model_view(Endpoint, name="catalyst_center", path="catalyst-center")
    class EndpointCatalystCenterView(generic.ObjectView):
        """Display Catalyst Center client details for an Endpoint with async loading."""

        queryset = Endpoint.objects.all()
        template_name = "netbox_catalyst_center/endpoint_tab.html"

        tab = ViewTab(
            label="Cisco Catalyst Center",
            weight=TAB_WEIGHT,
            permission=tab_perm("netbox_endpoints.view_endpoint"),
            hide_if_empty=False,
            visible=should_show_catalyst_tab_endpoint,
        )

        def get(self, request, pk):
            """Render initial tab with loading spinner - content loads via htmx."""
            endpoint = Endpoint.objects.get(pk=pk)
            return render(
                request,
                self.template_name,
                {
                    "object": endpoint,
                    "tab": self.tab,
                    "loading": True,
                },
            )

    class EndpointCatalystCenterContentView(LoginRequiredMixin, PermissionRequiredMixin, View):
        """HTMX endpoint that returns Catalyst Center content for async loading."""

        permission_required = plugin_perms("netbox_endpoints.view_endpoint")

        def get(self, request, pk):
            """Fetch Catalyst Center data and return HTML content."""
            endpoint = Endpoint.objects.select_related("endpoint_type__manufacturer", "site", "primary_ip4").get(pk=pk)

            client = get_client()
            config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})

            client_data = {}
            error = None

            if not client:
                error = "Catalyst Center not configured. Please configure the plugin in NetBox settings."
            else:
                # Endpoints use MAC address lookup
                mac_address = str(endpoint.mac_address) if endpoint.mac_address else None
                if mac_address:
                    client_data = client.get_client_detail(mac_address)
                    if "error" in client_data:
                        error = client_data.get("error")
                        client_data = {}
                else:
                    error = "No MAC address found on endpoint."

            # Get Catalyst Center URL for external links
            catalyst_url = config.get("catalyst_center_url", "").rstrip("/")

            return HttpResponse(
                render_to_string(
                    "netbox_catalyst_center/client_tab_content.html",
                    {
                        "object": endpoint,
                        "client_data": client_data,
                        "error": error,
                        "catalyst_url": catalyst_url,
                    },
                    request=request,
                )
            )

    class SyncEndpointFromDNACView(LoginRequiredMixin, PermissionRequiredMixin, View):
        """Sync endpoint data from Catalyst Center to NetBox."""

        permission_required = plugin_perms("netbox_endpoints.change_endpoint")

        def post(self, request, pk):
            """Sync IP address from Catalyst Center to NetBox endpoint."""
            from ipam.models import IPAddress
            from netbox_endpoints.models import Endpoint

            try:
                endpoint = Endpoint.objects.get(pk=pk)
            except Endpoint.DoesNotExist:
                return JsonResponse({"success": False, "error": "Endpoint not found"}, status=404)

            client = get_client()
            if not client:
                return JsonResponse(
                    {"success": False, "error": "Catalyst Center not configured"},
                    status=400,
                )

            # Get client data from Catalyst Center using MAC address
            mac_address = str(endpoint.mac_address) if endpoint.mac_address else None
            if not mac_address:
                return JsonResponse({"success": False, "error": "No MAC address on endpoint"}, status=400)

            dnac_data = client.get_client_detail(mac_address)

            if "error" in dnac_data:
                return JsonResponse({"success": False, "error": dnac_data["error"]}, status=400)

            changes = []
            dnac_ip = dnac_data.get("ip_address")

            if dnac_ip:
                # Try to find or create the IP address
                try:
                    # Search for existing IP
                    ip_obj = IPAddress.objects.filter(address__startswith=dnac_ip).first()

                    if not ip_obj:
                        # Create new IP address
                        ip_obj = IPAddress.objects.create(
                            address=f"{dnac_ip}/32",
                            description=f"Synced from Catalyst Center for {endpoint}",
                        )
                        changes.append(f"Created IP address {dnac_ip}")

                    # Update endpoint's primary_ip4
                    if endpoint.primary_ip4 != ip_obj:
                        endpoint.primary_ip4 = ip_obj
                        endpoint.save()
                        changes.append(f"Set primary IPv4 to {dnac_ip}")

                except Exception as e:
                    return JsonResponse({"success": False, "error": f"Failed to sync IP: {e}"}, status=500)

            if not changes:
                changes.append("No changes needed")

            return JsonResponse(
                {
                    "success": True,
                    "changes": changes,
                    "message": "; ".join(changes),
                }
            )


class CatalystCenterSettingsView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """View for configuring Catalyst Center plugin settings."""

    permission_required = PLUGIN_CONFIGURE_PERM
    template_name = "netbox_catalyst_center/settings.html"

    def get_current_config(self):
        """Get current plugin configuration."""
        return settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})

    def get_context(self, form, config):
        """Build context with sites and roles for import feature."""
        from dcim.models import DeviceRole, Site

        return {
            "form": form,
            "config": config,
            "sites": Site.objects.all().order_by("name"),
            "roles": DeviceRole.objects.all().order_by("name"),
        }

    def get(self, request):
        """Display the settings form."""
        config = self.get_current_config()
        form = CatalystCenterSettingsForm(initial=config)

        return render(
            request,
            self.template_name,
            self.get_context(form, config),
        )

    def post(self, request):
        """Handle settings form submission."""
        form = CatalystCenterSettingsForm(request.POST)

        if form.is_valid():
            messages.warning(
                request,
                "Settings must be configured in NetBox's configuration.py file. "
                "See the README for configuration instructions.",
            )
        else:
            messages.error(request, "Invalid settings provided.")

        return render(
            request,
            self.template_name,
            self.get_context(form, self.get_current_config()),
        )


class TestConnectionView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Test connection to Catalyst Center API."""

    # Used by both the Settings page and the Import page.
    def has_permission(self):
        user = self.request.user
        if not user.has_perms(plugin_perms()):
            return False
        return user.has_perm(PLUGIN_CONFIGURE_PERM) or user.has_perm("dcim.add_device")

    def post(self, request):
        """Test the Catalyst Center connection and return result."""
        client = get_client()

        if not client:
            return JsonResponse(
                {
                    "success": False,
                    "error": "Catalyst Center not configured",
                },
                status=400,
            )

        result = client.test_connection()

        if not result.get("success"):
            return JsonResponse(
                {
                    "success": False,
                    "error": result.get("error", "Unknown error"),
                },
                status=400,
            )

        return JsonResponse(
            {
                "success": True,
                "message": result.get("message"),
            }
        )


class SyncDeviceFromDNACView(LoginRequiredMixin, PermissionRequiredMixin, DeviceSyncer, View):
    """Sync device data from Catalyst Center to NetBox."""

    permission_required = plugin_perms("dcim.change_device")

    def post(self, request, pk):
        """
        Sync selected fields from Catalyst Center to NetBox device.

        Supports syncing: IP address, serial number, SNMP location, device type,
        platform (software type/version), custom fields, and interfaces.
        """
        import traceback

        try:
            device = Device.objects.get(pk=pk)
        except Device.DoesNotExist:
            return JsonResponse({"success": False, "error": "Device not found"}, status=404)

        try:
            return self._do_sync(request, device)
        except Exception as e:
            return JsonResponse(
                {
                    "success": False,
                    "error": f"Sync failed: {str(e)}",
                    "traceback": traceback.format_exc(),
                },
                status=500,
            )

    # Request keys → sync field names (body keys are "sync_<field>")
    SYNC_FIELDS = (
        "ip",
        "serial",
        "location",
        "device_type",
        "platform",
        "cc_id",
        "cc_series",
        "cc_role",
        "interfaces",
        "poe",
        "power_supplies",
        "stack",
    )

    def _do_sync(self, request, device):
        """Parse the Sync dialog's options, run the shared sync, and answer in the dialog's JSON shape."""
        import json

        from .autosync_logic import should_enable_flag

        try:
            body = json.loads(request.body) if request.body else {}
        except json.JSONDecodeError:
            body = {}
        body.setdefault("sync_ip", True)  # Default to True for backwards compatibility
        fields = {name for name in self.SYNC_FIELDS if body.get(f"sync_{name}")}

        client = get_client()
        if not client:
            return JsonResponse({"success": False, "error": "Catalyst Center not configured"}, status=400)

        result = self.sync(device, client, fields, overwrite_ips=bool(body.get("overwrite_ips", False)))
        if not result.success:
            return JsonResponse({"success": False, "error": result.error}, status=400)

        # A device someone synced by hand joins auto sync, unless they opted it out
        if should_enable_flag(device.custom_field_data.get("cc_auto_sync")):
            device.refresh_from_db()
            device.custom_field_data["cc_auto_sync"] = True
            device.save()

        if not result.changes:
            return JsonResponse(
                {"success": True, "message": "No changes needed - device is already in sync", "changes": []}
            )
        return JsonResponse(
            {
                "success": True,
                "message": f"Synced {len(result.changes)} field(s) from Catalyst Center",
                "changes": result.changes,
            }
        )


class AddDeviceToPnPView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Add a NetBox device to Catalyst Center PnP database."""

    permission_required = plugin_perms("dcim.change_device")

    def post(self, request, pk):
        try:
            device = Device.objects.select_related("device_type").get(pk=pk)
        except Device.DoesNotExist:
            return JsonResponse({"success": False, "error": "Device not found"}, status=404)

        serial = device.serial
        product_id = device.device_type.model if device.device_type else ""
        hostname = device.name or ""

        if not serial:
            return JsonResponse(
                {"success": False, "error": "Device has no serial number"},
                status=400,
            )
        if not product_id:
            return JsonResponse(
                {"success": False, "error": "Device has no product ID (device type model)"},
                status=400,
            )

        client = get_client()
        if not client:
            return JsonResponse(
                {"success": False, "error": "Catalyst Center not configured"},
                status=400,
            )

        result = client.add_device_pnp(serial, product_id, hostname=hostname)

        if "error" in result:
            return JsonResponse({"success": False, "error": result["error"]}, status=400)

        return JsonResponse({"success": True, "message": result.get("message", "Device added to PnP")})


class AddDeviceToInventoryView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Add a NetBox device to Catalyst Center inventory."""

    permission_required = plugin_perms("dcim.change_device")

    def post(self, request, pk):
        try:
            device = Device.objects.select_related("primary_ip4", "primary_ip6").get(pk=pk)
        except Device.DoesNotExist:
            return JsonResponse({"success": False, "error": "Device not found"}, status=404)

        ip_address = None
        if device.primary_ip4:
            ip_address = str(device.primary_ip4.address.ip)
        elif device.primary_ip6:
            ip_address = str(device.primary_ip6.address.ip)

        if not ip_address:
            return JsonResponse(
                {"success": False, "error": "Device has no primary IP address"},
                status=400,
            )

        client = get_client()
        if not client:
            return JsonResponse(
                {"success": False, "error": "Catalyst Center not configured"},
                status=400,
            )

        result = client.add_network_device(ip_address=ip_address)

        if "error" in result:
            return JsonResponse({"success": False, "error": result["error"]}, status=400)

        return JsonResponse(
            {
                "success": True,
                "message": result.get("message", "Device add request submitted"),
                "task_id": result.get("task_id"),
                "discovery_id": result.get("discovery_id"),
                "discovery_url": result.get("discovery_url"),
            }
        )


class AssignPrimaryIPView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Resolve device hostname via DNS and assign as primary IP."""

    permission_required = plugin_perms("dcim.change_device", "ipam.add_ipaddress")

    def post(self, request, pk):
        import socket

        from ipam.models import IPAddress, Prefix

        try:
            device = Device.objects.select_related("primary_ip4", "primary_ip6").get(pk=pk)
        except Device.DoesNotExist:
            return JsonResponse({"success": False, "error": "Device not found"}, status=404)

        if device.primary_ip4 or device.primary_ip6:
            return JsonResponse({"success": False, "error": "Device already has a primary IP"}, status=400)

        # Use provided IP or fall back to DNS lookup
        ip_str = request.POST.get("ip_address", "").strip()
        if not ip_str:
            hostname = device.name
            if hostname and "." not in hostname:
                # Try FQDN with common domain
                try:
                    socket.getaddrinfo(hostname, None)
                except socket.gaierror:
                    pass
            try:
                result = socket.getaddrinfo(hostname, None, socket.AF_INET)
                if result:
                    ip_str = result[0][4][0]
            except socket.gaierror:
                return JsonResponse(
                    {"success": False, "error": f"DNS lookup failed for '{hostname}'"},
                    status=400,
                )

        if not ip_str:
            return JsonResponse({"success": False, "error": "Could not resolve hostname"}, status=400)

        # Find matching prefix in NetBox to determine the correct mask
        import netaddr

        ip_obj = netaddr.IPAddress(ip_str)
        matching_prefixes = Prefix.objects.filter(prefix__net_contains=str(ip_obj)).order_by("-prefix__prefixlen")

        if matching_prefixes.exists():
            best_prefix = matching_prefixes.first()
            prefix_length = best_prefix.prefix.prefixlen
            vrf = best_prefix.vrf
        else:
            # No matching prefix — default to /32
            prefix_length = 32
            vrf = None

        ip_with_mask = f"{ip_str}/{prefix_length}"

        # Check if IP already exists in NetBox
        existing_ip = IPAddress.objects.filter(address=ip_with_mask, vrf=vrf).first()
        if existing_ip:
            ip_record = existing_ip
        else:
            ip_record = IPAddress(address=ip_with_mask, vrf=vrf, dns_name=device.name)
            ip_record.save()

        # Find or create a management interface to assign the IP to
        mgmt_intf = None
        # Try common management interface names
        for name in ["Loopback0", "mgmt0", "Management0", "Management1", "Vlan1"]:
            mgmt_intf = device.interfaces.filter(name=name).first()
            if mgmt_intf:
                break

        if not mgmt_intf:
            # Use the first interface available
            mgmt_intf = device.interfaces.first()

        if not mgmt_intf:
            # Create a Loopback0 interface
            from dcim.models import Interface

            mgmt_intf = Interface(device=device, name="Loopback0", type="virtual")
            mgmt_intf.save()

        # Assign IP to interface if not already assigned
        if not ip_record.assigned_object or ip_record.assigned_object != mgmt_intf:
            ip_record.assigned_object = mgmt_intf
            ip_record.save()

        # Set as primary IP
        device.primary_ip4 = ip_record
        device.save()

        prefix_info = (
            f" (from prefix {best_prefix.prefix})"
            if matching_prefixes.exists()
            else " (/32 — no matching prefix found)"
        )
        intf_name = mgmt_intf.name

        return JsonResponse(
            {
                "success": True,
                "message": f"Assigned {ip_with_mask} to {intf_name}{prefix_info}",
                "ip_address": ip_with_mask,
                "interface": intf_name,
            }
        )


class ExportPnPCSVView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Export a PnP CSV file for NetBox devices not in Catalyst Center."""

    permission_required = plugin_perms("dcim.view_device")

    def get(self, request):
        import csv
        import io

        from .catalyst_client import CatalystCenterClient

        client = get_client()
        if not client:
            return JsonResponse({"error": "Catalyst Center not configured"}, status=400)

        # Fetch all CC devices
        cc_result = client.search_devices("hostname", "*", limit=10000)
        if "error" in cc_result:
            return JsonResponse(
                {"error": f"Failed to fetch CC inventory: {cc_result['error']}"},
                status=400,
            )

        cc_devices = cc_result.get("devices", [])

        # Build lookup sets
        cc_hostnames = set()
        cc_ips = set()
        for d in cc_devices:
            hostname = d.get("hostname", "")
            if hostname:
                cc_hostnames.add(CatalystCenterClient._strip_domain(hostname.lower()))
            ip = d.get("management_ip", "")
            if ip:
                cc_ips.add(ip)

        # Get Cisco devices from NetBox
        cisco_mfrs = Manufacturer.objects.filter(slug__icontains="cisco")
        nb_devices = Device.objects.filter(device_type__manufacturer__in=cisco_mfrs).select_related(
            "primary_ip4", "device_type", "site"
        )

        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        missing_devices = []
        for device in nb_devices:
            nb_hostname = (device.name or "").lower()
            if config.get("strip_domain", True):
                nb_hostname = nb_hostname.split(".")[0]
            nb_ip = str(device.primary_ip4.address.ip) if device.primary_ip4 else ""

            if nb_hostname not in cc_hostnames and nb_ip not in cc_ips:
                missing_devices.append(device)

        # Generate CSV
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "Serial Number*",
                "Product ID*",
                "Device Name",
                "Site",
                "Profile*",
                "ManagementIP*",
                "SubnetMask*",
                "Gateway*",
                "VlanID",
                "Interface Name*",
            ]
        )

        for device in missing_devices:
            ip = str(device.primary_ip4.address.ip) if device.primary_ip4 else ""
            mask = ""
            if device.primary_ip4:
                prefix_len = device.primary_ip4.address.prefixlen
                bits = (0xFFFFFFFF >> (32 - int(prefix_len))) << (32 - int(prefix_len))
                mask = f"{(bits >> 24) & 0xFF}.{(bits >> 16) & 0xFF}.{(bits >> 8) & 0xFF}.{bits & 0xFF}"

            writer.writerow(
                [
                    device.serial or "",
                    device.device_type.model if device.device_type else "",
                    device.name or "",
                    f"Global/{device.site.name}" if device.site else "",
                    "",  # Profile
                    ip,
                    mask,
                    "",  # Gateway
                    "",  # VlanID
                    "",  # Interface Name
                ]
            )

        response = HttpResponse(output.getvalue(), content_type="text/csv")
        response["Content-Disposition"] = 'attachment; filename="pnp_import.csv"'
        return response


class ImportPageView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Dedicated page for searching and importing devices from Catalyst Center."""

    permission_required = plugin_perms("dcim.add_device")
    template_name = "netbox_catalyst_center/import.html"

    def get(self, request):
        """Display the import page."""
        from dcim.models import DeviceRole, Location, Site

        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})

        return render(
            request,
            self.template_name,
            {
                "config": config,
                "sites": Site.objects.all().order_by("name"),
                "locations": Location.objects.select_related("site").order_by("site__name", "name"),
                "roles": DeviceRole.objects.all().order_by("name"),
            },
        )


class SearchDevicesView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Search for devices in Catalyst Center inventory."""

    permission_required = plugin_perms("dcim.view_device")

    def get(self, request):
        """
        Search for devices in Catalyst Center.

        Query parameters:
            search_type: "hostname", "ip", or "mac"
            search_value: Search term (supports * wildcard)
            limit: Maximum results (default 50)
        """
        search_type = request.GET.get("search_type", "hostname")
        search_value = request.GET.get("search_value", "").strip()
        limit = int(request.GET.get("limit", 50))

        if not search_value:
            return JsonResponse({"error": "Search value is required"}, status=400)

        if search_type not in ("hostname", "ip", "mac"):
            return JsonResponse({"error": "Invalid search type"}, status=400)

        client = get_client()
        if not client:
            return JsonResponse({"error": "Catalyst Center not configured"}, status=400)

        result = client.search_devices(search_type, search_value, limit)

        if "error" in result:
            return JsonResponse({"error": result["error"]}, status=400)

        # Check which devices already exist in NetBox
        devices = result.get("devices", [])
        for device in devices:
            hostname = device.get("hostname", "")
            serial = device.get("serial_number", "")

            # Check if device exists by hostname or serial
            existing = None
            if hostname:
                from .catalyst_client import CatalystCenterClient

                hostname_base = CatalystCenterClient._strip_domain(hostname.lower())
                existing = Device.objects.filter(name__iexact=hostname_base).first()
                if not existing:
                    existing = Device.objects.filter(name__iexact=hostname).first()

            if not existing and serial:
                existing = Device.objects.filter(serial=serial).first()

            # Also check for virtual chassis member devices (hostname.1, hostname.2, etc.)
            is_stack = device.get("is_stack", False)
            stack_count = device.get("stack_count", 1)
            if not existing and is_virtual_chassis_enabled() and is_stack and stack_count > 1:
                from .catalyst_client import CatalystCenterClient

                hostname_base = CatalystCenterClient._strip_domain(hostname.lower()) if hostname else ""
                for member_num in range(1, stack_count + 1):
                    member_name = f"{hostname_base}.{member_num}"
                    existing = Device.objects.filter(name__iexact=member_name).first()
                    if existing:
                        break

            device["exists_in_netbox"] = existing is not None
            device["netbox_device_id"] = existing.pk if existing else None
            device["netbox_device_url"] = existing.get_absolute_url() if existing else None

        return JsonResponse(result)


def _import_as_virtual_chassis(
    dnac_device,
    hostname_base,
    device_type,
    role,
    default_site,
    device_platform,
    sync_interfaces,
    default_location=None,
):
    """
    Import a stacked device as a Virtual Chassis with multiple member devices.

    Creates:
    - One device per stack member (hostname.1, hostname.2, etc.)
    - A Virtual Chassis linking all members
    - Physical interfaces assigned to members based on slot number
    - Logical interfaces (VLANs, Loopbacks, etc.) assigned to master (member 1)

    Args:
        dnac_device: Device data from Catalyst Center
        hostname_base: Base hostname for the chassis
        device_type: NetBox DeviceType object (fallback if platform_list unavailable)
        role: NetBox DeviceRole object
        default_site: NetBox Site object
        device_platform: NetBox Platform object (or None)
        sync_interfaces: Whether to sync interfaces from CC
        default_location: NetBox Location object within default_site (or None)

    Returns:
        dict with:
            - success: bool
            - chassis_name: Name of the virtual chassis
            - members: List of created member devices info
            - interface_count: Total interfaces synced
            - poe_count: Total POE interfaces updated
            - error: Error message if failed
    """
    from dcim.models import Device, DeviceType, Interface, Manufacturer, VirtualChassis
    from django.db import transaction
    from extras.models import Tag

    from .catalyst_client import get_client

    # Get or create Catalyst Center tag
    cc_tag, _ = Tag.objects.get_or_create(
        slug="catalyst-center",
        defaults={
            "name": "Catalyst Center",
            "color": "00bcd4",  # Cisco teal
            "description": "Device imported from or managed by Cisco Catalyst Center",
        },
    )

    stack_count = dnac_device.get("stack_count", 1)
    serial_list = dnac_device.get("serial_list", [])
    platform_list = dnac_device.get("platform_list", [])
    management_ip = dnac_device.get("management_ip", "")
    device_id = dnac_device.get("device_id", "")

    # Ensure we have enough serials for all members
    while len(serial_list) < stack_count:
        serial_list.append("")

    # Fetch real StackWise priorities / active switch (outside the transaction —
    # external API call). Falls back to 255 for member 1 / 128 for the rest.
    stack_priorities, active_serial = {}, None
    if device_id:
        try:
            stack_client = get_client()
            if stack_client:
                stack_result = stack_client.get_device_stack(device_id)
                if "error" not in stack_result:
                    stack_priorities, active_serial = stack_priority_map(stack_result.get("members", []))
        except Exception:
            pass
    upper_serials = [s.upper() for s in serial_list]
    master_num = upper_serials.index(active_serial) + 1 if active_serial in upper_serials else 1

    # Get Cisco manufacturer for creating device types per member
    cisco_manufacturer, _ = Manufacturer.objects.get_or_create(
        slug="cisco",
        defaults={"name": "Cisco"},
    )

    created_members = []
    master_device = None
    newly_created_device_types = set()  # Track PKs of newly created device types

    try:
        with transaction.atomic():
            # Create Virtual Chassis first (using hostname as the name)
            vc = VirtualChassis(
                name=hostname_base,
            )
            vc.save()

            # Create member devices
            for member_num in range(1, stack_count + 1):
                member_name = f"{hostname_base}.{member_num}"
                member_serial = serial_list[member_num - 1] if member_num <= len(serial_list) else ""

                # Get the platform for this specific member from platform_list
                # Use the platform at the corresponding index (member_num - 1)
                # Fall back to the passed device_type if platform_list doesn't have enough entries
                if platform_list and member_num <= len(platform_list):
                    member_platform = platform_list[member_num - 1]
                    member_device_type, dt_created = resolve_device_type(cisco_manufacturer, member_platform)
                    if dt_created:
                        newly_created_device_types.add(member_device_type.pk)
                else:
                    member_device_type = device_type

                # Check if this member already exists
                existing = Device.objects.filter(name__iexact=member_name).first()
                if existing:
                    continue

                member_device = Device(
                    name=member_name,
                    device_type=member_device_type,
                    role=role,
                    site=default_site,
                    location=default_location,
                    serial=member_serial,
                    status="active",
                    platform=device_platform,
                    virtual_chassis=vc,
                    vc_position=member_num,
                    vc_priority=stack_priorities.get(member_serial.upper(), 255 if member_num == master_num else 128),
                    comments=(
                        f"Imported from Catalyst Center (Virtual Chassis member {member_num})\n"
                        f"SNMP Location: {dnac_device.get('snmp_location', 'N/A')}"
                    ),
                )
                member_device.save()

                # Populate custom fields
                mark_imported(member_device, dnac_device)
                member_device.save()

                # Add Catalyst Center tag
                member_device.tags.add(cc_tag)

                created_members.append(
                    {
                        "name": member_name,
                        "netbox_id": member_device.pk,
                        "serial": member_serial,
                        "vc_position": member_num,
                        "device_type": member_device_type.model,
                    }
                )

                # ACTIVE switch (per CC) is the master; member 1 if unknown
                if member_num == master_num:
                    master_device = member_device

            if not master_device:
                raise ValueError("Failed to create master device")

            # Set master on the virtual chassis and update member count
            vc.master = master_device
            vc.member_count = len(created_members)
            vc.save()

            # Reuse a Management interface if the device type template already
            # instantiated one (NetBox auto-creates components from device type
            # templates on Device.save()), otherwise create one.
            mgmt_interface = master_device.interfaces.filter(name__iexact="Management").first()
            if not mgmt_interface:
                mgmt_interface = Interface(
                    device=master_device,
                    name="Management",
                    type="1000base-t",
                )
                mgmt_interface.save()

            # Create IP address on master if available
            if management_ip:
                from ipam.models import IPAddress

                ip_with_prefix = f"{management_ip}/32"
                existing_ip = IPAddress.objects.filter(address=ip_with_prefix).first()

                if existing_ip:
                    existing_ip.assigned_object = mgmt_interface
                    existing_ip.save()
                    master_device.primary_ip4 = existing_ip
                else:
                    new_ip = IPAddress(
                        address=ip_with_prefix,
                        assigned_object=mgmt_interface,
                        description="Management IP from Catalyst Center",
                    )
                    new_ip.save()
                    master_device.primary_ip4 = new_ip

                master_device.save()

        # Sync interfaces if requested (outside transaction - external API call)
        interface_count = 0
        poe_count = 0
        if sync_interfaces and device_id:
            client = get_client()
            if client:
                try:
                    # Build a device lookup for each member by position
                    member_devices = {d.vc_position: d for d in Device.objects.filter(virtual_chassis=vc)}

                    # Debug logging
                    import logging

                    logger = logging.getLogger(__name__)
                    logger.info(f"VC Import - member_devices keys: {list(member_devices.keys())}")
                    for pos, dev in member_devices.items():
                        logger.info(f"VC Import - Position {pos}: {dev.name} (pk={dev.pk})")

                    sync_view = SyncDeviceFromDNACView()
                    iface_result = sync_view._sync_interfaces_virtual_chassis(
                        master_device, member_devices, client, device_id
                    )

                    for change in iface_result.get("changes", []):
                        if "created" in change:
                            parts = change.split()
                            for i, part in enumerate(parts):
                                if part == "created" and i > 0:
                                    try:
                                        interface_count = int(parts[i - 1])
                                    except ValueError:
                                        pass

                    # Sync POE data for all members
                    for member_device in member_devices.values():
                        try:
                            poe_result = sync_view._sync_poe(member_device, client, device_id)
                            for change in poe_result.get("changes", []):
                                if "updated" in change:
                                    parts = change.split()
                                    for i, part in enumerate(parts):
                                        if part == "updated" and i > 0:
                                            try:
                                                poe_count += int(parts[i - 1])
                                            except ValueError:
                                                pass
                        except Exception:
                            pass

                    # Auto-create interface templates on newly created device types
                    # Use member 1's interfaces (they have 1/0/x naming which is correct for templates)
                    if newly_created_device_types and 1 in member_devices:
                        vc_config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
                        if vc_config.get("create_interface_templates", False):
                            member_1 = member_devices[1]
                            for dt_pk in newly_created_device_types:
                                try:
                                    dt = DeviceType.objects.get(pk=dt_pk)
                                    tmpl_count = sync_view._create_templates_from_device(dt, member_1)
                                    if tmpl_count:
                                        logger.info(f"Created {tmpl_count} interface templates on {dt.model}")
                                except Exception as tmpl_err:
                                    logger.warning(f"Failed to create interface templates: {tmpl_err}")

                except Exception as e:
                    import logging

                    logging.getLogger(__name__).warning(
                        f"Failed to sync interfaces for virtual chassis {hostname_base}: {e}"
                    )

        return {
            "success": True,
            "chassis_name": hostname_base,
            "virtual_chassis_id": vc.pk,
            "members": created_members,
            "interface_count": interface_count,
            "poe_count": poe_count,
        }

    except Exception as e:
        return {
            "success": False,
            "error": str(e),
        }


class ImportDevicesView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Import devices from Catalyst Center to NetBox."""

    permission_required = plugin_perms("dcim.add_device")

    def post(self, request):
        """
        Import selected devices from Catalyst Center to NetBox.

        Request body (JSON):
            devices: Array of device objects from search results
            default_site_id: Site ID to assign devices to
            default_location_id: Location ID within the site (optional)
            default_role_id: Device role ID (optional)
        """
        import json

        from dcim.models import (
            DeviceRole,
            DeviceType,
            Interface,
            Location,
            Manufacturer,
            Platform,
            Site,
        )
        from extras.models import Tag

        try:
            body = json.loads(request.body) if request.body else {}
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON"}, status=400)

        devices_to_import = body.get("devices", [])
        default_site_id = body.get("default_site_id")
        default_location_id = body.get("default_location_id")
        default_role_id = body.get("default_role_id")
        sync_interfaces = body.get("sync_interfaces", False)

        if not devices_to_import:
            return JsonResponse({"error": "No devices to import"}, status=400)

        # Enforce maximum import limit
        MAX_IMPORT_LIMIT = 25
        if len(devices_to_import) > MAX_IMPORT_LIMIT:
            return JsonResponse(
                {"error": f"Maximum {MAX_IMPORT_LIMIT} devices can be imported at a time"},
                status=400,
            )

        if not default_site_id:
            return JsonResponse({"error": "Default site is required"}, status=400)

        # Get default site
        try:
            default_site = Site.objects.get(pk=default_site_id)
        except Site.DoesNotExist:
            return JsonResponse({"error": "Site not found"}, status=400)

        # Get default location if specified — must belong to the chosen site
        default_location = None
        if default_location_id:
            try:
                default_location = Location.objects.get(pk=default_location_id, site=default_site)
            except Location.DoesNotExist:
                return JsonResponse(
                    {"error": "Location not found or does not belong to the selected site"},
                    status=400,
                )

        # Get default role if specified
        default_role = None
        if default_role_id:
            try:
                default_role = DeviceRole.objects.get(pk=default_role_id)
            except DeviceRole.DoesNotExist:
                pass

        # Get or create Cisco manufacturer
        cisco_manufacturer, _ = Manufacturer.objects.get_or_create(
            slug="cisco",
            defaults={"name": "Cisco"},
        )

        # Get or create Catalyst Center tag for imported devices
        cc_tag, _ = Tag.objects.get_or_create(
            slug="catalyst-center",
            defaults={
                "name": "Catalyst Center",
                "color": "00bcd4",  # Cisco teal
                "description": "Device imported from or managed by Cisco Catalyst Center",
            },
        )

        results = {
            "created": [],
            "skipped": [],
            "errors": [],
        }

        for dnac_device in devices_to_import:
            hostname = dnac_device.get("hostname", "")
            serial = dnac_device.get("serial_number", "")
            platform = dnac_device.get("platform", "")
            management_ip = dnac_device.get("management_ip", "")
            software_type = resolve_software_type(dnac_device) or ""
            software_version = dnac_device.get("software_version", "")

            # Deduplicate platform if it contains duplicates (e.g., "C9800-40-K9, C9800-40-K9")
            if platform and "," in platform:
                platform_parts = [p.strip() for p in platform.split(",")]
                # Remove duplicates while preserving order
                seen = set()
                unique_parts = []
                for p in platform_parts:
                    if p and p not in seen:
                        seen.add(p)
                        unique_parts.append(p)
                platform = ", ".join(unique_parts) if len(unique_parts) > 1 else unique_parts[0] if unique_parts else ""

            if not hostname:
                results["errors"].append({"device": dnac_device, "error": "No hostname"})
                continue

            # Normalize hostname using configured strip_domain setting
            from .catalyst_client import CatalystCenterClient

            hostname_base = CatalystCenterClient._strip_domain(hostname)

            # Check if device already exists
            existing = Device.objects.filter(name__iexact=hostname_base).first()
            if not existing and serial:
                existing = Device.objects.filter(serial=serial).first()

            # Also check for virtual chassis member devices (hostname.1, hostname.2, etc.)
            is_stack = dnac_device.get("is_stack", False)
            stack_count = dnac_device.get("stack_count", 1)
            if not existing and is_virtual_chassis_enabled() and is_stack and stack_count > 1:
                # Check if any virtual chassis member already exists
                for member_num in range(1, stack_count + 1):
                    member_name = f"{hostname_base}.{member_num}"
                    existing = Device.objects.filter(name__iexact=member_name).first()
                    if existing:
                        break

            if existing:
                results["skipped"].append(
                    {
                        "hostname": hostname_base,
                        "reason": "Already exists in NetBox",
                        "netbox_id": existing.pk,
                    }
                )
                continue

            # Resolve device type — checks part_number first (devicetype-library
            # convention), falls back to model, creates new if neither match.
            if platform:
                device_type, device_type_created = resolve_device_type(cisco_manufacturer, platform)
            else:
                # Use generic type if platform unknown
                device_type, device_type_created = DeviceType.objects.get_or_create(
                    manufacturer=cisco_manufacturer,
                    model="Unknown",
                    defaults={"slug": "cisco-unknown"},
                )

            # Determine device role from Catalyst Center data if no default specified
            # Priority: device_family > role
            role = default_role
            if not role:
                device_family = dnac_device.get("device_family", "").lower()
                dnac_role = dnac_device.get("role", "").upper()

                # Family-based role mapping (most accurate)
                family_mapping = {
                    "wireless controller": "wireless-controller",
                    "switches and hubs": "access-switch",
                    "routers": "router",
                    "unified ap": "access-point",
                    "voice and telephony": "voice-gateway",
                }

                # Role-based mapping (fallback)
                role_mapping = {
                    "ACCESS": "access-switch",
                    "DISTRIBUTION": "distribution-switch",
                    "CORE": "core-switch",
                    "BORDER ROUTER": "router",
                    "UNKNOWN": "network-device",
                }

                # Try family first, then role
                role_slug = None
                for family_key, slug in family_mapping.items():
                    if family_key in device_family:
                        role_slug = slug
                        break

                if not role_slug:
                    role_slug = role_mapping.get(dnac_role, "network-device")

                role, _ = DeviceRole.objects.get_or_create(
                    slug=role_slug,
                    defaults={"name": role_slug.replace("-", " ").title()},
                )

            try:
                # Create or get platform if software info available
                device_platform = None
                if software_type and software_version:
                    # Get or create parent platform (software type)
                    parent_platform, _ = Platform.objects.get_or_create(
                        slug=software_type.lower().replace(" ", "-"),
                        defaults={"name": software_type},
                    )

                    # Get or create child platform (software version under parent)
                    child_slug = (
                        f"{software_type.lower()}-{software_version.lower()}".replace(" ", "-")
                        .replace("(", "")
                        .replace(")", "")
                    )
                    device_platform, _ = Platform.objects.get_or_create(
                        slug=child_slug,
                        defaults={
                            "name": software_version,
                            "parent": parent_platform,
                        },
                    )

                    # Update parent if it was created without one
                    if device_platform.parent != parent_platform:
                        device_platform.parent = parent_platform
                        device_platform.save()

                # Check if this is a stack and virtual chassis mode is enabled
                is_stack = dnac_device.get("is_stack", False)
                stack_count = dnac_device.get("stack_count", 1)

                if is_virtual_chassis_enabled() and is_stack and stack_count > 1:
                    # Import as virtual chassis with multiple member devices
                    vc_result = _import_as_virtual_chassis(
                        dnac_device=dnac_device,
                        hostname_base=hostname_base,
                        device_type=device_type,
                        role=role,
                        default_site=default_site,
                        default_location=default_location,
                        device_platform=device_platform,
                        sync_interfaces=sync_interfaces,
                    )

                    if vc_result.get("success"):
                        results["created"].append(
                            {
                                "hostname": hostname_base,
                                "netbox_id": (vc_result["members"][0]["netbox_id"] if vc_result["members"] else None),
                                "device_type": device_type.model,
                                "ip": management_ip,
                                "platform": (f"{software_type}/{software_version}" if software_type else None),
                                "interface_count": vc_result.get("interface_count", 0),
                                "poe_count": vc_result.get("poe_count", 0),
                                "virtual_chassis": True,
                                "virtual_chassis_id": vc_result.get("virtual_chassis_id"),
                                "member_count": len(vc_result.get("members", [])),
                            }
                        )
                    else:
                        results["errors"].append(
                            {
                                "hostname": hostname_base,
                                "error": vc_result.get("error", "Unknown error creating virtual chassis"),
                            }
                        )
                    continue

                # Create the device (single device mode - non-stack or VC disabled)
                new_device = Device(
                    name=hostname_base,
                    device_type=device_type,
                    role=role,
                    site=default_site,
                    location=default_location,
                    serial=serial or "",
                    status="active",
                    platform=device_platform,
                    comments=f"Imported from Catalyst Center\nSNMP Location: {dnac_device.get('snmp_location', 'N/A')}",
                )
                new_device.save()

                # Populate custom fields

                mark_imported(new_device, dnac_device)
                new_device.save()

                # Add Catalyst Center tag
                new_device.tags.add(cc_tag)

                # Reuse a Management interface if the device type template already
                # instantiated one (NetBox auto-creates components from device type
                # templates on Device.save()), otherwise create one.
                mgmt_interface = new_device.interfaces.filter(name__iexact="Management").first()
                if not mgmt_interface:
                    mgmt_interface = Interface(
                        device=new_device,
                        name="Management",
                        type="1000base-t",
                    )
                    mgmt_interface.save()

                # Create IP address if available
                if management_ip:
                    ip_with_prefix = f"{management_ip}/32"
                    existing_ip = IPAddress.objects.filter(address=ip_with_prefix).first()

                    if existing_ip:
                        # IP exists - reassign to this device
                        existing_ip.assigned_object = mgmt_interface
                        existing_ip.save()
                        new_device.primary_ip4 = existing_ip
                    else:
                        # Create new IP
                        new_ip = IPAddress(
                            address=ip_with_prefix,
                            assigned_object=mgmt_interface,
                            description="Management IP from Catalyst Center",
                        )
                        new_ip.save()
                        new_device.primary_ip4 = new_ip

                    new_device.save()

                # Sync interfaces if requested
                interface_count = 0
                poe_count = 0
                if sync_interfaces:
                    device_id = dnac_device.get("device_id")
                    if device_id:
                        client = get_client()
                        if client:
                            try:
                                # Use the sync view's interface sync method
                                sync_view = SyncDeviceFromDNACView()
                                iface_result = sync_view._sync_interfaces(new_device, client, device_id)
                                # Parse interface count from result
                                for change in iface_result.get("changes", []):
                                    if "created" in change:
                                        # Extract number like "153 created"
                                        parts = change.split()
                                        for i, part in enumerate(parts):
                                            if part == "created" and i > 0:
                                                try:
                                                    interface_count = int(parts[i - 1])
                                                except ValueError:
                                                    pass

                                # Now sync POE data (interfaces exist, so POE can update them)
                                try:
                                    poe_result = sync_view._sync_poe(new_device, client, device_id)
                                    # Parse POE count from result
                                    for change in poe_result.get("changes", []):
                                        if "updated" in change:
                                            parts = change.split()
                                            for i, part in enumerate(parts):
                                                if part == "updated" and i > 0:
                                                    try:
                                                        poe_count = int(parts[i - 1])
                                                    except ValueError:
                                                        pass
                                except Exception as poe_err:
                                    import logging

                                    logging.getLogger(__name__).warning(
                                        f"Failed to sync POE for {hostname_base}: {poe_err}"
                                    )

                                # Auto-create interface templates on newly created device types
                                if device_type_created:
                                    import_config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
                                    if import_config.get("create_interface_templates", False):
                                        try:
                                            tmpl_count = sync_view._create_templates_from_device(
                                                device_type, new_device
                                            )
                                            if tmpl_count:
                                                import logging

                                                logging.getLogger(__name__).info(
                                                    f"Created {tmpl_count} interface templates on {device_type.model}"
                                                )
                                        except Exception as tmpl_err:
                                            import logging

                                            logging.getLogger(__name__).warning(
                                                f"Failed to create interface templates for {device_type.model}: {tmpl_err}"
                                            )
                            except Exception as iface_err:
                                # Log but don't fail the import
                                import logging

                                logging.getLogger(__name__).warning(
                                    f"Failed to sync interfaces for {hostname_base}: {iface_err}"
                                )

                results["created"].append(
                    {
                        "hostname": hostname_base,
                        "netbox_id": new_device.pk,
                        "device_type": device_type.model,
                        "ip": management_ip,
                        "platform": (f"{software_type}/{software_version}" if software_type else None),
                        "interface_count": interface_count,
                        "poe_count": poe_count,
                    }
                )

            except Exception as e:
                results["errors"].append(
                    {
                        "hostname": hostname_base,
                        "error": str(e),
                    }
                )

        return JsonResponse(
            {
                "success": True,
                "created_count": len(results["created"]),
                "skipped_count": len(results["skipped"]),
                "error_count": len(results["errors"]),
                "results": results,
            }
        )


class InventoryComparisonView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """
    Dashboard view comparing NetBox inventory with Catalyst Center inventory.

    Shows:
    - Devices in CC but not in NetBox (missing from NetBox)
    - Devices in NetBox but not in CC (missing from CC)
    - Devices in both with data mismatches (serial, IP, etc.)
    """

    permission_required = plugin_perms("dcim.view_device")
    template_name = "netbox_catalyst_center/comparison.html"

    def get(self, request):
        """Display the inventory comparison dashboard with stats only."""
        from dcim.models import Device, Interface, Manufacturer, Site
        from django.utils import timezone
        from ipam.models import IPAddress

        client = get_client()

        # Initialize results - counts only, no device lists
        comparison = {
            "last_updated": timezone.now(),
            "error": None,
            # CC stats
            "cc_devices": 0,
            "cc_switches": 0,
            "cc_routers": 0,
            "cc_aps": 0,
            "cc_other": 0,
            "cc_interfaces": 0,
            "cc_sites": 0,
            "cc_health_score": 0,
            "cc_health_good": 0,
            "cc_health_fair": 0,
            "cc_health_bad": 0,
            # NetBox stats
            "nb_devices": 0,
            "nb_cisco_devices": 0,
            "nb_cc_managed_devices": 0,  # Devices with cc_device_id set
            "nb_cc_tagged_devices": 0,  # Devices with catalyst-center tag
            "nb_interfaces": 0,
            "nb_cisco_interfaces": 0,
            "nb_sites": 0,
            "nb_ips": 0,
        }

        # Get NetBox stats (fast Django ORM counts)
        cisco_manufacturers = Manufacturer.objects.filter(slug__icontains="cisco") | Manufacturer.objects.filter(
            name__icontains="cisco"
        )

        comparison["nb_devices"] = Device.objects.count()
        comparison["nb_cisco_devices"] = Device.objects.filter(
            device_type__manufacturer__in=cisco_manufacturers
        ).count()

        # Count devices that are actually managed by Catalyst Center
        # These have the cc_device_id custom field populated with a non-empty value
        # Note: JSON null values in PostgreSQL need special handling
        # We use a raw SQL condition to check for non-null, non-empty values
        comparison["nb_cc_managed_devices"] = Device.objects.extra(
            where=[
                "custom_field_data->>'cc_device_id' IS NOT NULL",
                "custom_field_data->>'cc_device_id' != ''",
            ]
        ).count()

        # Count devices with catalyst-center tag
        from extras.models import Tag

        cc_tag = Tag.objects.filter(slug="catalyst-center").first()
        if cc_tag:
            comparison["nb_cc_tagged_devices"] = Device.objects.filter(tags=cc_tag).count()

        comparison["nb_interfaces"] = Interface.objects.count()
        comparison["nb_cisco_interfaces"] = Interface.objects.filter(
            device__device_type__manufacturer__in=cisco_manufacturers
        ).count()
        comparison["nb_sites"] = Site.objects.count()
        comparison["nb_ips"] = IPAddress.objects.count()

        if not client:
            comparison["error"] = "Catalyst Center not configured"
            return render(request, self.template_name, {"comparison": comparison})

        # Fetch Catalyst Center stats (fast count endpoints only)
        try:
            # Device counts
            comparison["cc_devices"] = client._make_request("/dna/intent/api/v1/network-device/count").get(
                "response", 0
            )
            comparison["cc_switches"] = client._make_request(
                "/dna/intent/api/v1/network-device/count?family=Switches and Hubs"
            ).get("response", 0)
            comparison["cc_routers"] = client._make_request(
                "/dna/intent/api/v1/network-device/count?family=Routers"
            ).get("response", 0)
            comparison["cc_aps"] = client._make_request(
                "/dna/intent/api/v1/network-device/count?family=Unified AP"
            ).get("response", 0)
            comparison["cc_other"] = (
                comparison["cc_devices"] - comparison["cc_switches"] - comparison["cc_routers"] - comparison["cc_aps"]
            )

            # Interface and site counts
            comparison["cc_interfaces"] = client._make_request("/dna/intent/api/v1/interface/count").get("response", 0)
            comparison["cc_sites"] = client._make_request("/dna/intent/api/v1/site/count").get("response", 0)

            # Network health
            health_result = client._make_request("/dna/intent/api/v1/network-health")
            if "response" in health_result and health_result["response"]:
                health_data = health_result["response"][0]
                comparison["cc_health_score"] = health_data.get("healthScore", 0)
                comparison["cc_health_good"] = int(health_data.get("goodCount", 0))
                comparison["cc_health_fair"] = int(health_data.get("fairCount", 0))
                comparison["cc_health_bad"] = int(health_data.get("badCount", 0))

        except Exception as e:
            comparison["error"] = f"Failed to fetch from Catalyst Center: {e}"

        return render(request, self.template_name, {"comparison": comparison})


class ConfigDiffView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Compare configurations of two Catalyst Center devices."""

    permission_required = plugin_perms("dcim.view_device")
    template_name = "netbox_catalyst_center/config_diff.html"

    def get(self, request):
        client = get_client()
        device_list = []
        error = None

        if client:
            try:
                device_list = client.get_device_names_with_configs()
            except Exception as e:
                logger.error(f"Failed to fetch devices for diff: {e}")
                error = str(e)
        else:
            error = "Catalyst Center not configured."

        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        catalyst_url = config.get("catalyst_center_url", "").rstrip("/")

        device_a_id = request.GET.get("device_a", "")
        device_b_id = request.GET.get("device_b", "")
        diff_html = ""
        config_a = ""
        config_b = ""
        device_a_name = ""
        device_b_name = ""

        device_id_to_name = {did: name for name, did in device_list}

        if device_a_id and device_b_id and client:
            device_a_name = device_id_to_name.get(device_a_id, device_a_id)
            device_b_name = device_id_to_name.get(device_b_id, device_b_id)
            try:
                config_a_data = client.get_device_config(device_a_id)
                config_b_data = client.get_device_config(device_b_id)
                config_a = config_a_data.get("config", "")
                config_b = config_b_data.get("config", "")

                if config_a and config_b:
                    diff = difflib.unified_diff(
                        config_a.splitlines(),
                        config_b.splitlines(),
                        fromfile=device_a_name,
                        tofile=device_b_name,
                        lineterm="",
                    )
                    diff_html = "\n".join(diff)
                elif not config_a:
                    error = f"Could not fetch config for {device_a_name}"
                elif not config_b:
                    error = f"Could not fetch config for {device_b_name}"
            except Exception as e:
                logger.error(f"Config diff error: {e}")
                error = str(e)

        return render(
            request,
            self.template_name,
            {
                "device_list": device_list,
                "device_a": device_a_id,
                "device_b": device_b_id,
                "device_a_name": device_a_name,
                "device_b_name": device_b_name,
                "diff_html": diff_html,
                "config_a": config_a,
                "config_b": config_b,
                "error": error,
                "catalyst_url": catalyst_url,
            },
        )


class ConfigAuditView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Run security audit on a Catalyst Center device configuration."""

    permission_required = plugin_perms("dcim.view_device")
    template_name = "netbox_catalyst_center/config_audit.html"

    def get(self, request):
        client = get_client()
        device_list = []
        error = None

        if client:
            try:
                device_list = client.get_device_names_with_configs()
            except Exception as e:
                logger.error(f"Failed to fetch devices for audit: {e}")
                error = str(e)
        else:
            error = "Catalyst Center not configured."

        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        catalyst_url = config.get("catalyst_center_url", "").rstrip("/")

        device_id = request.GET.get("device", "")
        audit_html = ""
        device_name = ""

        device_id_to_name = {did: name for name, did in device_list}

        if device_id and client:
            device_name = device_id_to_name.get(device_id, device_id)
            try:
                config_data = client.get_device_config(device_id)
                config_text = config_data.get("config", "")

                if config_text:
                    from ciscoconfaudit import CiscoConfAudit
                    from rich.console import Console

                    console = Console(record=True, width=160)
                    audit = CiscoConfAudit()
                    audit.console = console
                    audit.global_config(config_text)
                    audit.interface_config(config_text)
                    for table in [audit.global_table, audit.interface_table]:
                        if table and len(table.columns) > 1:
                            table.columns[1].min_width = 30
                    audit.get_report()
                    audit_html = console.export_html(inline_styles=True)

                    body_match = re.search(r"<body[^>]*>(.*?)</body>", audit_html, re.DOTALL)
                    if body_match:
                        audit_html = body_match.group(1).strip()
                    audit_html = re.sub(r"<(?!/?(span|pre|code|br)\b)", "&lt;", audit_html)
                    audit_html = audit_html.replace(
                        "background-color: #ffffff", "background-color: transparent"
                    ).replace("color: #000000", "color: inherit")
                else:
                    error = config_data.get("error", f"No config available for {device_name}")
            except ImportError:
                error = "ciscoconfaudit package not installed. Add ciscoconfaudit>=0.2.0 to requirements-extra.txt."
            except Exception as e:
                logger.error(f"Config audit error for {device_name}: {e}")
                error = str(e)

        return render(
            request,
            self.template_name,
            {
                "device_list": device_list,
                "device_id": device_id,
                "device_name": device_name,
                "audit_html": audit_html,
                "error": error,
                "catalyst_url": catalyst_url,
            },
        )


class NeighborDiscoveryView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Discover CDP/LLDP neighbors via Catalyst Center Command Runner."""

    permission_required = plugin_perms("dcim.view_device")
    template_name = "netbox_catalyst_center/neighbor_discovery.html"

    def get(self, request):
        from dcim.models import Interface as DcimInterface
        from dcim.models import VirtualChassis

        from .neighbors import (
            get_interface_name_variants,
            normalize_interface_name,
            parse_cdp_neighbors,
            parse_lldp_neighbors,
        )

        client = get_client()
        device_list = []
        error = None

        if client:
            try:
                device_list = client.get_device_names_with_configs()
            except Exception as e:
                logger.error(f"Failed to fetch devices for neighbor discovery: {e}")
                error = str(e)
        else:
            error = "Catalyst Center not configured."

        plugin_config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        catalyst_url = plugin_config.get("catalyst_center_url", "").rstrip("/")
        strip_domain = plugin_config.get("strip_domain", True)

        device_id = request.GET.get("device", "")
        protocol = request.GET.get("protocol", "cdp")
        device_name = ""
        neighbors = []

        device_id_to_name = {did: name for name, did in device_list}

        if device_id and client:
            device_name = device_id_to_name.get(device_id, device_id)

            try:
                all_neighbors = []

                if protocol in ("cdp", "both"):
                    cdp_result = client.run_cli_command(device_id, "show cdp neighbors detail")
                    if "error" not in cdp_result:
                        all_neighbors.extend(parse_cdp_neighbors(cdp_result.get("output", "")))
                    elif protocol == "cdp":
                        error = cdp_result.get("error", "Failed to run CDP command")

                if protocol in ("lldp", "both"):
                    lldp_result = client.run_cli_command(device_id, "show lldp neighbors detail")
                    if "error" not in lldp_result:
                        all_neighbors.extend(parse_lldp_neighbors(lldp_result.get("output", "")))
                    elif protocol == "lldp":
                        error = lldp_result.get("error", "Failed to run LLDP command")

                # Cross-reference with NetBox
                # First, find the source device in NetBox
                source_device = None
                try:
                    source_device = Device.objects.filter(name__iexact=device_name).first()
                    if not source_device and strip_domain:
                        # Try without domain
                        source_device = Device.objects.filter(name__istartswith=device_name.split(".")[0]).first()
                except Exception:
                    pass

                for neighbor in all_neighbors:
                    neighbor_hostname = neighbor["device_id"]
                    # Strip domain from neighbor hostname if configured
                    if strip_domain and "." in neighbor_hostname:
                        neighbor_hostname_short = neighbor_hostname.split(".")[0]
                    else:
                        neighbor_hostname_short = neighbor_hostname

                    # Normalize interface names
                    local_intf_name = normalize_interface_name(neighbor.get("local_interface", ""))
                    remote_intf_name = normalize_interface_name(neighbor.get("remote_interface", ""))
                    neighbor["local_interface_normalized"] = local_intf_name
                    neighbor["remote_interface_normalized"] = remote_intf_name

                    # Look up neighbor device in NetBox
                    nb_neighbor = None
                    nb_neighbor_vc = None
                    device_match_method = None
                    try:
                        # 1. Exact name match (stripped hostname)
                        nb_neighbor = Device.objects.filter(name__iexact=neighbor_hostname_short).first()
                        if nb_neighbor:
                            device_match_method = "name"
                        # 2. Exact name match (full FQDN)
                        if not nb_neighbor:
                            nb_neighbor = Device.objects.filter(name__iexact=neighbor_hostname).first()
                            if nb_neighbor:
                                device_match_method = "fqdn"
                        # 3. Virtual Chassis match — CDP/LLDP reports the VC name (e.g., "SHCd1c1")
                        #    but NetBox names members as "SHCd1c1.1", "SHCd1c1.2", etc.
                        if not nb_neighbor:
                            nb_neighbor_vc = VirtualChassis.objects.filter(name__iexact=neighbor_hostname_short).first()
                            if not nb_neighbor_vc:
                                nb_neighbor_vc = VirtualChassis.objects.filter(name__iexact=neighbor_hostname).first()
                            if nb_neighbor_vc:
                                nb_neighbor = nb_neighbor_vc.master
                                device_match_method = "vc"
                    except Exception:
                        pass

                    neighbor["nb_neighbor_device"] = nb_neighbor
                    neighbor["nb_neighbor_url"] = nb_neighbor.get_absolute_url() if nb_neighbor else None
                    neighbor["nb_neighbor_vc"] = nb_neighbor_vc
                    neighbor["device_match_method"] = device_match_method

                    # Look up local interface on source device
                    # Try all name variants (full name, abbreviation, original)
                    # e.g., CDP says "FastEthernet0/0" but NetBox may have "Fa0/0"
                    local_intf = None
                    local_match_info = None
                    local_variants = get_interface_name_variants(neighbor.get("local_interface", ""))
                    if source_device and local_variants:
                        for variant in local_variants:
                            local_intf = DcimInterface.objects.filter(device=source_device, name=variant).first()
                            if local_intf:
                                if variant != neighbor.get("local_interface", ""):
                                    local_match_info = f"matched as {variant}"
                                break
                        # If source is in a VC, search all members
                        if not local_intf and source_device.virtual_chassis:
                            for variant in local_variants:
                                local_intf = DcimInterface.objects.filter(
                                    device__virtual_chassis=source_device.virtual_chassis,
                                    name=variant,
                                ).first()
                                if local_intf:
                                    local_match_info = f"on VC member {local_intf.device.name}"
                                    if variant != neighbor.get("local_interface", ""):
                                        local_match_info += f" as {variant}"
                                    break
                    neighbor["nb_local_interface"] = local_intf
                    neighbor["nb_local_interface_id"] = local_intf.pk if local_intf else None
                    neighbor["local_match_info"] = local_match_info

                    # Look up remote interface on neighbor device
                    # Try all name variants, search across VC members if applicable
                    remote_intf = None
                    remote_match_info = None
                    remote_variants = get_interface_name_variants(neighbor.get("remote_interface", ""))
                    if nb_neighbor and remote_variants:
                        for variant in remote_variants:
                            remote_intf = DcimInterface.objects.filter(device=nb_neighbor, name=variant).first()
                            if remote_intf:
                                if variant != neighbor.get("remote_interface", ""):
                                    remote_match_info = f"matched as {variant}"
                                break
                        # If neighbor is in a VC, search all members
                        if not remote_intf and (nb_neighbor_vc or nb_neighbor.virtual_chassis):
                            vc = nb_neighbor_vc or nb_neighbor.virtual_chassis
                            for variant in remote_variants:
                                remote_intf = DcimInterface.objects.filter(
                                    device__virtual_chassis=vc,
                                    name=variant,
                                ).first()
                                if remote_intf:
                                    remote_match_info = f"on VC member {remote_intf.device.name}"
                                    if variant != neighbor.get("remote_interface", ""):
                                        remote_match_info += f" as {variant}"
                                    break
                    neighbor["nb_remote_interface"] = remote_intf
                    neighbor["nb_remote_interface_id"] = remote_intf.pk if remote_intf else None
                    neighbor["remote_match_info"] = remote_match_info

                    # Check cable status
                    if local_intf and remote_intf:
                        if local_intf.cable and remote_intf.cable and local_intf.cable == remote_intf.cable:
                            neighbor["cable_status"] = "connected"
                            neighbor["cable_id"] = local_intf.cable.pk
                        elif local_intf.cable or remote_intf.cable:
                            neighbor["cable_status"] = "mismatch"
                        else:
                            neighbor["cable_status"] = "missing"
                    elif local_intf or remote_intf:
                        neighbor["cable_status"] = "partial"
                    else:
                        neighbor["cable_status"] = "unknown"

                # Build a lookup of CC device names for enrichment
                cc_name_to_id = {name.lower(): did for name, did in device_list}

                # Enrich neighbors not in NetBox
                for neighbor in all_neighbors:
                    if neighbor.get("nb_neighbor_device"):
                        continue  # Already matched in NetBox

                    neighbor_hostname = neighbor["device_id"]
                    if strip_domain and "." in neighbor_hostname:
                        hostname_short = neighbor_hostname.split(".")[0]
                    else:
                        hostname_short = neighbor_hostname

                    # Check if neighbor is in Catalyst Center
                    cc_device_id = cc_name_to_id.get(hostname_short.lower()) or cc_name_to_id.get(
                        neighbor_hostname.lower()
                    )
                    neighbor["cc_device_id"] = cc_device_id

                    # Try to match CDP platform to a NetBox DeviceType
                    # CDP platform looks like "cisco WS-C3650-48PD" or "Cisco IOS Software..."
                    platform_str = neighbor.get("platform", "")
                    matched_device_type = None
                    if platform_str:
                        from dcim.models import DeviceType

                        # Extract potential model from platform string
                        # Common patterns: "cisco WS-C3650-48PD", "C9300-48T"
                        parts = platform_str.replace(",", "").split()
                        for part in parts:
                            # Skip generic words
                            if part.lower() in ("cisco", "systems", "inc", "inc."):
                                continue
                            dt = DeviceType.objects.filter(model__iexact=part).first()
                            if dt:
                                matched_device_type = dt
                                break
                    neighbor["matched_device_type"] = matched_device_type

                neighbors = all_neighbors

            except Exception as e:
                logger.error(f"Neighbor discovery error for {device_name}: {e}")
                error = str(e)

        # Count summary stats
        stats = {
            "total": len(neighbors),
            "connected": sum(1 for n in neighbors if n.get("cable_status") == "connected"),
            "missing": sum(1 for n in neighbors if n.get("cable_status") == "missing"),
            "unknown": sum(1 for n in neighbors if n.get("cable_status") in ("unknown", "partial")),
            "mismatch": sum(1 for n in neighbors if n.get("cable_status") == "mismatch"),
        }

        return render(
            request,
            self.template_name,
            {
                "device_list": device_list,
                "device_id": device_id,
                "device_name": device_name,
                "protocol": protocol,
                "neighbors": neighbors,
                "stats": stats,
                "error": error,
                "catalyst_url": catalyst_url,
                "source_device": source_device if device_id else None,
            },
        )


class CreateCablesView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Create cables in NetBox from discovered neighbor connections."""

    permission_required = plugin_perms("dcim.add_cable")

    def post(self, request):
        from dcim.models import Cable, CableTermination
        from dcim.models import Interface as DcimInterface
        from django.contrib.contenttypes.models import ContentType

        pairs = request.POST.getlist("cable_pair")
        if not pairs:
            return JsonResponse({"error": "No cable pairs selected"}, status=400)

        iface_ct = ContentType.objects.get_for_model(DcimInterface)
        created = 0
        cables = []
        errors = []

        for pair in pairs:
            try:
                local_id, remote_id = pair.split(":")
                local_intf = DcimInterface.objects.get(pk=int(local_id))
                remote_intf = DcimInterface.objects.get(pk=int(remote_id))

                # Check neither interface already has a cable
                if local_intf.cable:
                    errors.append(f"{local_intf.device}:{local_intf} already has a cable")
                    continue
                if remote_intf.cable:
                    errors.append(f"{remote_intf.device}:{remote_intf} already has a cable")
                    continue

                label = f"{local_intf.device}:{local_intf} <> {remote_intf.device}:{remote_intf}"[:100]
                cable = Cable(status="connected", label=label)
                cable.save()
                CableTermination.objects.create(
                    cable=cable, cable_end="A", termination_type=iface_ct, termination_id=local_intf.pk
                )
                CableTermination.objects.create(
                    cable=cable, cable_end="B", termination_type=iface_ct, termination_id=remote_intf.pk
                )
                created += 1
                cables.append(
                    {
                        "id": cable.pk,
                        "label": label,
                        "url": f"/dcim/cables/{cable.pk}/",
                    }
                )

            except DcimInterface.DoesNotExist:
                errors.append(f"Interface not found for pair {pair}")
            except Exception as e:
                errors.append(f"Error creating cable for {pair}: {e}")

        return JsonResponse(
            {
                "created": created,
                "cables": cables,
                "errors": errors,
            }
        )


# Catalyst Center families preselected on the Sync Devices page
DEFAULT_SYNC_FAMILIES = ("Routers", "Switches and Hubs")


def _normalize_device_name(raw):
    """Lowercase short hostname; IP-address names are kept whole."""
    s = (raw or "").strip().lower()
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", s):
        return s
    return s.split(".")[0]


def _split_serials(raw):
    """Catalyst Center lists stack serials comma-separated."""
    return [s.strip().upper() for s in (raw or "").split(",") if s.strip()]


class SyncDevicesView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """
    Device-level diff between NetBox and Catalyst Center inventory, with actions
    to import Catalyst Center devices into NetBox and add NetBox devices to
    Catalyst Center (inventory discovery or PnP).

    Matches by normalized hostname, then management IP vs NetBox primary IP,
    then any serial (stacks carry several serials in Catalyst Center).
    """

    permission_required = plugin_perms("dcim.view_device")
    template_name = "netbox_catalyst_center/sync_devices.html"

    def get(self, request):
        from dcim.choices import DeviceStatusChoices
        from dcim.models import DeviceRole, Location, Site

        direction = request.GET.get("direction", "both")
        status = request.GET.get("status", "active")
        roles = request.GET.getlist("role")
        families = request.GET.getlist("family")
        run = request.GET.get("run") == "1"

        config = settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
        context = {
            "direction": direction,
            "status": status,
            "selected_roles": roles,
            "selected_families": families,
            "status_choices": [(c[0], c[1]) for c in DeviceStatusChoices.CHOICES],
            "roles": DeviceRole.objects.order_by("name"),
            "families": [],
            "catalyst_url": config.get("catalyst_center_url", "").rstrip("/"),
            "ran": False,
            "error": None,
            "can_import": request.user.has_perm("dcim.add_device"),
            "can_add_to_cc": request.user.has_perm("dcim.change_device"),
        }

        client = get_client()
        if not client:
            context["error"] = "Catalyst Center not configured."
            return render(request, self.template_name, context)

        try:
            cc_all = client._get_all_devices()
        except Exception as e:
            logger.error(f"Device diff: failed to fetch Catalyst Center devices: {e}")
            context["error"] = f"Failed to fetch devices from Catalyst Center: {e}"
            return render(request, self.template_name, context)

        context["families"] = sorted({d.get("family") for d in cc_all if d.get("family")})
        if not run:
            # First visit: preselect switches/routers so thousands of APs don't flood the page
            context["selected_families"] = [f for f in context["families"] if f in DEFAULT_SYNC_FAMILIES]
            return render(request, self.template_name, context)
        if not cc_all:
            context["error"] = "Catalyst Center returned no devices."
            return render(request, self.template_name, context)

        # The family filter only narrows the "missing from NetBox" list; NetBox devices are
        # matched against all of Catalyst Center so a family filter can't make them look missing.
        fam_filter = {f.lower() for f in families}
        cc_devices = [d for d in cc_all if (d.get("family") or "").lower() in fam_filter] if fam_filter else cc_all

        # Catalyst Center only manages Cisco gear, so only Cisco devices are compared
        nb_qs = (
            Device.objects.filter(
                Q(device_type__manufacturer__slug__icontains="cisco")
                | Q(device_type__manufacturer__name__icontains="cisco")
            )
            .exclude(name__isnull=True)
            .exclude(name="")
            .select_related("role", "site", "device_type", "primary_ip4", "primary_ip6")
            .only(
                "id",
                "name",
                "serial",
                "status",
                "role__name",
                "site__name",
                "device_type__model",
                "primary_ip4__address",
                "primary_ip6__address",
            )
        )
        if status:
            nb_qs = nb_qs.filter(status=status)
        if roles:
            nb_qs = nb_qs.filter(role__slug__in=roles)

        nb_devices = []
        for d in nb_qs:
            ip = d.primary_ip4 or d.primary_ip6
            nb_devices.append(
                {
                    "id": d.id,
                    "name": d.name,
                    "role": d.role.name if d.role else "",
                    "site": d.site.name if d.site else "",
                    "serial": (d.serial or "").strip(),
                    "model": d.device_type.model if d.device_type else "",
                    "primary_ip": str(ip.address.ip) if ip else None,
                }
            )

        summary = {"cc_count": len(cc_devices), "nb_count": len(nb_devices)}

        if direction != "cc_missing":
            cc_names = {_normalize_device_name(d.get("hostname")) for d in cc_all}
            cc_ips = {d.get("managementIpAddress") for d in cc_all if d.get("managementIpAddress")}
            cc_serials = {s for d in cc_all for s in _split_serials(d.get("serialNumber"))}
            matched = {"name": 0, "ip": 0, "serial": 0}
            missing = []
            for nb in nb_devices:
                if _normalize_device_name(nb["name"]) in cc_names:
                    matched["name"] += 1
                elif nb["primary_ip"] and nb["primary_ip"] in cc_ips:
                    matched["ip"] += 1
                elif nb["serial"] and nb["serial"].upper() in cc_serials:
                    matched["serial"] += 1
                else:
                    missing.append(nb)
            context["nb_missing_from_cc"] = sorted(missing, key=lambda x: x["name"].lower())
            summary["nb_matched"] = matched

        if direction != "nb_missing":
            nb_names = {_normalize_device_name(d["name"]) for d in nb_devices}
            nb_ips = {d["primary_ip"] for d in nb_devices if d["primary_ip"]}
            nb_serials = {d["serial"].upper() for d in nb_devices if d["serial"]}
            missing = [
                d
                for d in cc_devices
                if _normalize_device_name(d.get("hostname")) not in nb_names
                and d.get("managementIpAddress") not in nb_ips
                and not any(s in nb_serials for s in _split_serials(d.get("serialNumber")))
            ]
            context["cc_missing_from_nb"] = sorted(
                (client.format_device_summary(d) for d in missing), key=lambda x: (x.get("hostname") or "").lower()
            )
            if context["can_import"]:
                context["sites"] = Site.objects.order_by("name")
                context["locations"] = Location.objects.select_related("site").order_by("site__name", "name")

        context["summary"] = summary
        context["show_nb"] = direction != "cc_missing"
        context["show_cc"] = direction != "nb_missing"
        context["ran"] = True
        return render(request, self.template_name, context)


# --- Auto Sync page ------------------------------------------------------------


def _auto_sync_summary(data):
    """One-line summary of an auto-sync job's report."""
    if not isinstance(data, dict) or "devices" not in data:
        return ""
    parts = [f"{data['devices']} devices", f"{data.get('changed', 0)} changed"]
    for key, label in (("not_found", "not in CC"), ("skipped", "skipped"), ("errors", "errors")):
        if data.get(key):
            parts.append(f"{data[key]} {label}")
    return " · ".join(parts)


def _auto_sync_jobs():
    from core.models import Job

    from .jobs import AutoSyncJob

    return Job.objects.filter(name=AutoSyncJob.name, object_id__isnull=True)


def _auto_sync_in_flight(jobs):
    from core.choices import JobStatusChoices
    from django.utils import timezone

    from .autosync_logic import job_in_flight

    now = timezone.now()
    return next(
        (
            j
            for j in jobs.filter(status__in=(JobStatusChoices.STATUS_PENDING, JobStatusChoices.STATUS_RUNNING))
            if job_in_flight(j.status, j.created, now)
        ),
        None,
    )


def _auto_sync_worker_count():
    """Live NetBox workers on the queue auto-sync jobs go to (0 on an instance without rqworker)."""
    from utilities.rqworker import get_queue_for_model, get_workers_for_queue

    try:
        return get_workers_for_queue(get_queue_for_model(None))
    except Exception:  # Redis unreachable: treat as no worker
        logger.exception("Could not count RQ workers")
        return 0


NO_WORKER_MESSAGE = (
    "No NetBox worker is running for this instance, so the run would never start. "
    "Auto sync runs on the instance whose worker (manage.py rqworker) is up."
)


class AutoSyncView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Auto sync status: schedule, last run, recent runs with per-device changes, Run now."""

    permission_required = plugin_perms("dcim.view_device")

    def get(self, request):
        from urllib.parse import urlencode

        from core.choices import JobStatusChoices
        from django.urls import reverse
        from django.utils.dateparse import parse_datetime

        from .autosync_logic import last_result_by_device, result_group
        from .jobs import AUTO_SYNC_FIELDS, AUTO_SYNC_INTERVAL

        jobs = _auto_sync_jobs()
        recent = list(jobs.exclude(status=JobStatusChoices.STATUS_SCHEDULED).order_by("-created")[:20])
        for job in recent:
            job.summary = _auto_sync_summary(job.data)
            job.rows = job.data.get("results", []) if isinstance(job.data, dict) else []

        # Synced devices table: each flagged device with its result from the latest completed run
        latest = next((j for j in recent if j.status == JobStatusChoices.STATUS_COMPLETED), None)
        lookup = last_result_by_device(latest.data if latest else None)
        show = request.GET.get("show", "all")
        devices, opted_out, counts = [], [], {"all": 0, "changed": 0, "problem": 0}
        flagged = Device.objects.filter(custom_field_data__has_key="cc_auto_sync").select_related("site")
        for d in flagged.order_by("name"):
            flag = d.custom_field_data.get("cc_auto_sync")
            if flag is False:
                opted_out.append(d)
                continue
            if flag is not True:
                continue
            d.last_status, d.last_changes = lookup(d.pk)
            d.group = result_group(d.last_status)
            changed = d.custom_field_data.get("cc_last_sync")
            d.last_changed = parse_datetime(changed) if changed else None
            d.cc_id = d.custom_field_data.get("cc_device_id") or ""
            counts["all"] += 1
            if d.group in counts:
                counts[d.group] += 1
            if show == "all" or d.group == show:
                devices.append(d)
        return render(
            request,
            "netbox_catalyst_center/auto_sync.html",
            {
                "interval": AUTO_SYNC_INTERVAL,
                "fields": AUTO_SYNC_FIELDS,
                "next_run": jobs.filter(status=JobStatusChoices.STATUS_SCHEDULED).order_by("scheduled").first(),
                "last": recent[0] if recent else None,
                "recent": recent,
                "in_flight": _auto_sync_in_flight(jobs) is not None,
                "flagged_count": counts["all"],
                "has_worker": _auto_sync_worker_count() > 0,
                "no_worker_message": NO_WORKER_MESSAGE,
                "devices": devices,
                "opted_out": opted_out,
                "counts": counts,
                "show": show,
                "latest_run": latest,
                "catalyst_url": settings.PLUGINS_CONFIG.get("netbox_catalyst_center", {})
                .get("catalyst_center_url", "")
                .rstrip("/"),
                "flagged_url": reverse("dcim:device_list") + "?" + urlencode({"cf_cc_auto_sync": "True"}),
                "can_run": request.user.has_perms(plugin_perms("dcim.change_device")),
            },
        )


class RunAutoSyncView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """POST: queue an auto-sync run now (refused while one is pending or running)."""

    permission_required = plugin_perms("dcim.change_device")

    def post(self, request):
        from django.shortcuts import redirect

        from .jobs import AutoSyncJob

        if not _auto_sync_worker_count():
            messages.error(request, NO_WORKER_MESSAGE)
            return redirect("plugins:netbox_catalyst_center:auto_sync")
        queued = _auto_sync_in_flight(_auto_sync_jobs())
        if queued:
            messages.info(request, f"Auto sync is already {queued.status} (job #{queued.pk}).")
        else:
            job = AutoSyncJob.enqueue(user=request.user)
            messages.success(request, f"Auto sync queued (job #{job.pk}).")
        return redirect("plugins:netbox_catalyst_center:auto_sync")
