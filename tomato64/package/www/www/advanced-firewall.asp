<!DOCTYPE html>
<!--
	Tomato GUI
	Copyright (C) 2006-2010 Jonathan Zarate
	http://www.polarcloud.com/tomato/

	Tomato VLAN GUI
	Copyright (C) 2011 Augusto Bott
	http://code.google.com/p/tomato-sdhc-vlan/

	For use with Tomato Firmware only.
	No part of this file may be used without permission.
-->
<html lang="en-GB">
<head>
<meta http-equiv="content-type" content="text/html;charset=utf-8">
<meta name="robots" content="noindex,nofollow">
<title>[<% ident(); %>] Advanced: Firewall</title>
<link rel="stylesheet" type="text/css" href="tomato.css?r=@GIT_HASH@">
<% css(); %>
<script src="tomato.js?r=@GIT_HASH@"></script>
<style>
.firewall-matrix-scroll { overflow-x: auto; width: 0; min-width: 100%; }
table.firewall-service-matrix { min-width: 1050px; }
table.firewall-nat-matrix { min-width: 360px; }
.firewall-matrix th { padding: 5px; text-align: center; }
.firewall-matrix thead th { background-color: var(--tomato-panel-background, transparent); color: inherit; }
.firewall-matrix tbody th { text-align: left; white-space: nowrap; }
.firewall-matrix tbody td { text-align: center; }
.firewall-matrix input[type="text"] { box-sizing: border-box; min-width: 9em; width: 100%; }
</style>

<script>

/* TOMATO64-REMOVE-BEGIN */
//	<% nvram("block_wan,block_wan_limit,block_wan_limit_icmp,nf_loopback,fw_strict_input,lan_fw_vlan_services,ne_syncookies,DSCP_fix_enable,multicast_pass,multicast_lan,multicast_quickleave,multicast_custom,lan_ifname,udpxy_enable,udpxy_lan,udpxy_stats,udpxy_clients,udpxy_port,udpxy_wanface,ne_snat,emf_enable,force_igmpv2,wan_dhcp_pass,fw_blackhole,tcp_clamp_disable"); %>
/* TOMATO64-REMOVE-END */
/* TOMATO64-BEGIN */
//	<% nvram("block_wan,block_wan_limit,block_wan_limit_icmp,nf_loopback,fw_strict_input,lan_fw_vlan_services,lan_fw_block_tcp,lan_fw_block_udp,ipv6_nat66_vlans,ipv6_snat66_vlans,ne_syncookies,DSCP_fix_enable,multicast_pass,multicast_lan,multicast_quickleave,multicast_custom,multicast_upstream,lan_ifname,udpxy_enable,udpxy_lan,udpxy_stats,udpxy_clients,udpxy_port,udpxy_wanface,ne_snat,emf_enable,force_igmpv2,wan_dhcp_pass,fw_blackhole,tcp_clamp_disable,flow_offloading,wed_offloading,bridger_enable,packet_steering,steering_flows,steering_flows_custom"); %>
/* TOMATO64-END */

var cprefix = 'advanced_firewall';
var vlanServiceOptions = [
	{ id: 'telnet', bit: 1, title: 'Telnet' },
	{ id: 'openvpn', bit: 2, title: 'OpenVPN servers' },
	{ id: 'ftp', bit: 4, title: 'FTP server' },
	{ id: 'snmp', bit: 8, title: 'SNMP' },
	{ id: 'wireguard', bit: 16, title: 'WireGuard' },
	{ id: 'pptp', bit: 32, title: 'PPTP' },
	{ id: 'samba', bit: 64, title: 'Samba' },
	{ id: 'transmission', bit: 128, title: 'Transmission' },
	{ id: 'nginx', bit: 256, title: 'Nginx' },
	{ id: 'upnp', bit: 512, title: 'UPnP / PCP / NAT-PMP' }
];

function verifyFields(focused, quiet) {
	for (var bridgeId = 1; bridgeId <= MAX_BRIDGE_ID; ++bridgeId) {
		if (nvram['lan'+bridgeId+'_ifname'] != 'br'+bridgeId)
			continue;
		var protocols = ['tcp', 'udp'];
		for (var p = 0; p < protocols.length; ++p) {
			var protocol = protocols[p];
			var portField = E('_lan'+bridgeId+'_fw_block_'+protocol);
			if (portField.value && !v_iptport(portField, quiet))
				return 0;
			var slots = portField.value ? portField.value.split(',').reduce(function(n, p) { return n + (p.indexOf('-') >= 0 ? 2 : 1); }, 0) : 0;
			if (slots > 15) {
				ferror.set(portField, 'At most 15 ports; each range counts as two', quiet);
				return 0;
			}
			ferror.clear(portField);
		}
	}
/* ICMP */
	E('_f_icmp_limit').disabled = !E('_f_icmp').checked;
	E('_f_icmp_limit_icmp').disabled = (!E('_f_icmp').checked || !E('_f_icmp_limit').checked);

/* PROXY-BEGIN */
	var enable_mcast = E('_f_multicast').checked;
	var mcast_lan_selected = 0;

	for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
		var p = i ? i : '';
		var field = E('_f_multicast_lan'+p);
		var ifname = nvram['lan'+p+'_ifname'];

		field.disabled = (!enable_mcast || !ifname);
		if (!ifname)
			field.checked = 0;
		else if (field.checked)
			mcast_lan_selected = 1;
	}

	E('_f_multicast_quickleave').disabled = !enable_mcast;

/* TOMATO64-BEGIN */
	var upstream = E('_multicast_upstream');
	upstream.disabled = !enable_mcast || !mcast_lan_selected;
	if (!upstream.disabled && upstream.value) {
		var upstreamFound = false;
		for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
			var p = i ? i : '';
			if (nvram['lan'+p+'_ifname'] != upstream.value)
				continue;
			upstreamFound = true;
			if (E('_f_multicast_lan'+p).checked) {
				ferror.set(upstream, 'The upstream bridge cannot also be downstream.', quiet);
				return 0;
			}
		}
		if (!upstreamFound) {
			ferror.set(upstream, 'Select an available upstream bridge.', quiet);
			return 0;
		}
	}
	ferror.clear(upstream);
/* TOMATO64-END */

	var mcast_custom_enable = 0;
/* disable multicast_custom textarea if lanX is checked / selected */
	E('_multicast_custom').disabled = (!enable_mcast || mcast_lan_selected);
/* check if more than 50 charactars are in the textarea (no plausibility test) */
	if (!E('_multicast_custom').disabled) {
		if (v_length('_multicast_custom', 1, 50, 2048))
			mcast_custom_enable = 1;
		else
			mcast_custom_enable = 0;
	}
	else
		ferror.clear('_multicast_custom');
/* IGMP proxy enable checked but no lanX checked and no custom config */
	if (enable_mcast && !mcast_lan_selected && !mcast_custom_enable) {
		ferror.set('_f_multicast', 'IGMP proxy must be enabled in at least one LAN bridge OR you have to use custom configuration', quiet);
		return 0;
	}
/* IGMP proxy enable checked but custom config / textarea length not OK */
	else if (enable_mcast && mcast_custom_enable && !v_length('_multicast_custom', quiet, 0, 2048))
		return 0;
/* IGMP proxy clear */
	else
		ferror.clear('_f_multicast');

	var enable_udpxy = E('_f_udpxy_enable').checked;
	var udpxy_lan_count = 0;

	for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
		var p = i ? i : '';
		var field = E('_f_udpxy_lan'+p);
		var ifname = nvram['lan'+p+'_ifname'];

		field.disabled = (!enable_udpxy || !ifname);
		if (!ifname)
			field.checked = 0;
		else if (field.checked)
			++udpxy_lan_count;
	}

	E('_f_udpxy_stats').disabled = !enable_udpxy;
	E('_f_udpxy_clients').disabled = !enable_udpxy;
	E('_f_udpxy_port').disabled = !enable_udpxy;
	E('_f_udpxy_wanface').disabled = !enable_udpxy;

/* TOMATO64-WIFI-BEGIN */
/* TOMATO64-WED-BEGIN */
	var hw_offload = (E('_flow_offloading').value == 2);
/* TOMATO64-BRIDGER-BEGIN */
	/* WED is also what puts bridger's LAN <-> WiFi flows in hardware, and it does not
	 * depend on routed flow offloading, so either one is enough to make it useful.
	 */
	if (E('_bridger_enable').value == 1)
		hw_offload = true;
/* TOMATO64-BRIDGER-END */

	/* always shown; grayed out and forced off unless one of them is on */
	E('_wed_offloading').disabled = !hw_offload;
	if (!hw_offload)
		E('_wed_offloading').value = 0;
/* TOMATO64-WED-END */

	var steering_on = E('_packet_steering').value != 0;
	var steering_custom = E('_steering_flows').value == 'custom';

	PR(E('_steering_flows')).style.display = steering_on ? '' : 'none';

	elem.display('_steering_flows_custom', (steering_on && steering_custom));
	E('_steering_flows_custom').disabled = (!steering_on || !steering_custom);
	E('steering_note').style.display = steering_on ? '' : 'none';
/* TOMATO64-WIFI-END */

/* udpxy check: only one interface can be selected to listen on OR no interface (listen on default: 0.0.0.0) */
	if (enable_udpxy && (udpxy_lan_count > 1)) {
		ferror.set('_f_udpxy_enable', 'Udpxy: please select only one LAN interface or none (see notes)', quiet);
		return 0;
/* udpxy clear */
	}
	else
		ferror.clear('_f_udpxy_enable');
/* PROXY-END */

	return 1;
}

function save() {
	if (!verifyFields(null, 0))
		return;

	var fom = E('t_fom');
	fom.block_wan.value = fom._f_icmp.checked ? 0 : 1;
	fom.block_wan_limit.value = fom._f_icmp_limit.checked? 1 : 0;
	fom.block_wan_limit_icmp.value = fom._f_icmp_limit_icmp.value;

	fom.ne_syncookies.value = fom._f_syncookies.checked ? 1 : 0;
	fom.DSCP_fix_enable.value = fom._f_DSCP_fix_enable.checked ? 1 : 0;
/* PROXY-BEGIN */
	fom.multicast_pass.value = fom._f_multicast.checked ? 1 : 0;
	fom.multicast_quickleave.value = fom._f_multicast_quickleave.checked ? 1 : 0;
	fom.udpxy_enable.value = fom._f_udpxy_enable.checked ? 1 : 0;
	fom.udpxy_stats.value = fom._f_udpxy_stats.checked ? 1 : 0;
	fom.udpxy_clients.value = fom._f_udpxy_clients.value;
	fom.udpxy_port.value = fom._f_udpxy_port.value;
	fom.udpxy_wanface.value = fom._f_udpxy_wanface.value;

	for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
		var p = i ? i : '';
		fom['multicast_lan'+p].value = fom['_f_multicast_lan'+p].checked ? 1 : 0;
		fom['udpxy_lan'+p].value = fom['_f_udpxy_lan'+p].checked ? 1 : 0;
	}
/* PROXY-END */
/* EMF-BEGIN */
	fom.emf_enable.value = fom._f_emf.checked ? 1 : 0;
	if (fom.emf_enable.value != nvram.emf_enable)
		fom._service.value = '*';
/* EMF-END */
	fom.force_igmpv2.value = fom._f_force_igmpv2.checked ? 1 : 0;
	for (var bridgeId = 1; bridgeId <= MAX_BRIDGE_ID; ++bridgeId) {
		var serviceKey = 'lan'+bridgeId+'_fw_vlan_services';
		if (nvram['lan'+bridgeId+'_ifname'] != 'br'+bridgeId) {
			fom[serviceKey].value = nvram[serviceKey] || 0;
			continue;
		}

		var services = 0;
		for (var service = 0; service < vlanServiceOptions.length; ++service) {
			var option = vlanServiceOptions[service];
			if (fom['_f_fw_vlan'+bridgeId+'_'+option.id].checked)
				services |= option.bit;
		}
		fom[serviceKey].value = services;
	}
	fom.wan_dhcp_pass.value = fom._f_wan_dhcp_pass.checked ? 1 : 0;
	fom.fw_blackhole.value = fom._f_fw_blackhole.checked ? 1 : 0;
	fom.tcp_clamp_disable.value = fom._f_tcp_clamp_disable.checked ? 0 : 1;

/* IPV6-BEGIN */
	var nat66 = Number(nvram.ipv6_nat66_vlans) || 0;
	var snat66 = Number(nvram.ipv6_snat66_vlans) || 0;
	for (var bridgeId = 0; bridgeId <= MAX_BRIDGE_ID; ++bridgeId) {
		var natField = E('_f_nat66_'+bridgeId);
		var snatField = E('_f_snat66_'+bridgeId);
		if (!natField || !snatField)
			continue;
		var bit = 1 << bridgeId;
		nat66 = natField.checked ? nat66 | bit : nat66 & ~bit;
		snat66 = snatField.checked ? snat66 | bit : snat66 & ~bit;
	}
	fom.ipv6_nat66_vlans.value = nat66;
	fom.ipv6_snat66_vlans.value = snat66;
/* IPV6-END */

/* BCM53XX-BEGIN */
	if (nvram.flow_offloading == 2 && fom.flow_offloading.value != 2) {
		if (confirm("Your settings will be saved. A reboot is required for them to take effect. Reboot now? (Cancel: reboot later)")) {
			fom._reboot.value = 1;
			form.submit(fom, 0);
		}
		else { /* continue without reboot (user wants it that way) */
			form.submit(fom, 1);
		}
		return;
	}
/* BCM53XX-END */
/* TOMATO64-WED-BEGIN */
	/* a disabled field is left out of the submit, which would leave a stale 1 in
	 * nvram while the page shows Disabled - so enable it for the submit
	 */
	fom.wed_offloading.disabled = 0;
	if (fom.wed_offloading.value != nvram.wed_offloading) {
		if (confirm("Your settings will be saved. A reboot is required for them to take effect. Reboot now? (Cancel: reboot later)")) {
			fom._reboot.value = 1;
			form.submit(fom, 0);
                }
		else { /* countinue without reboot (user wants it that way) */
			form.submit(fom, 1);
		}
	}
	else {
/* TOMATO64-WED-END */
	form.submit(fom, 1);
/* TOMATO64-WED-BEGIN */
	}
	/* the submit has read the form by now; gray the field out again */
	verifyFields(null, 1);
/* TOMATO64-WED-END */
}

function init() {
	restoreVisibility(cprefix, 'notes');

	eventHandler();
}
</script>
</head>

<body onload="init()">
<form id="t_fom" method="post" action="tomato.cgi">
<table id="container">
<tr><td colspan="2" id="header">
	<div class="title"><a href="/">Tomato64</a></div>
	<div class="version">Version <% version(); %> on <% nv("t_model_name"); %><span class="blinking bl2"><script><% anonupdate(); %> anon_update()</script>&nbsp;</span></div>
</td></tr>
<tr id="body"><td id="navi"><script>navi()</script></td>
<td id="content">
<div id="ident"><% ident(); %> | <script>wikiLink();</script></div>

<!-- / / / -->

<input type="hidden" name="_nextpage" value="advanced-firewall.asp">
<input type="hidden" name="_service" value="firewall-restart">
/* TOMATO64-WIFI-BEGIN */
<input type="hidden" name="_reboot" value="0">
/* TOMATO64-WIFI-END */
<input type="hidden" name="block_wan">
<input type="hidden" name="block_wan_limit">
<input type="hidden" name="block_wan_limit_icmp">
<input type="hidden" name="ne_syncookies">
<input type="hidden" name="DSCP_fix_enable">
<!-- PROXY-BEGIN -->
<input type="hidden" name="multicast_pass">
<input type="hidden" name="multicast_quickleave">
<input type="hidden" name="udpxy_enable">
<input type="hidden" name="udpxy_stats">
<input type="hidden" name="udpxy_clients">
<input type="hidden" name="udpxy_port">
<input type="hidden" name="udpxy_wanface">
<script>
for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
	var p = i ? i : '';
	W('<input type="hidden" name="multicast_lan'+p+'">');
	W('<input type="hidden" name="udpxy_lan'+p+'">');
}
</script>
<!-- PROXY-END -->
<!-- EMF-BEGIN -->
<input type="hidden" name="emf_enable">
<!-- EMF-END -->
<input type="hidden" name="force_igmpv2">
<input type="hidden" name="wan_dhcp_pass">
<input type="hidden" name="fw_blackhole">
<input type="hidden" name="tcp_clamp_disable">
<!-- IPV6-BEGIN -->
<input type="hidden" name="ipv6_nat66_vlans">
<input type="hidden" name="ipv6_snat66_vlans">
<!-- IPV6-END -->
<script>
for (var bridgeId = 1; bridgeId <= MAX_BRIDGE_ID; ++bridgeId)
	W('<input type="hidden" name="lan'+bridgeId+'_fw_vlan_services">');
</script>

<!-- / / / -->

<div class="section-title">Firewall</div>
<div class="section">
	<script>
		var firewallFields = [
			{ title: 'WAN interfaces respond to Ping and Traceroute', name: 'f_icmp', type: 'checkbox', value: nvram.block_wan == '0' },
			{ title: 'Limit communication to', indent: 2, multi: [
				{ name: 'f_icmp_limit', type: 'checkbox', value: nvram.block_wan_limit != '0' },
				{ name: 'f_icmp_limit_icmp', type: 'text', maxlen: 3, size: 3, prefix: ' &nbsp;', suffix: ' &nbsp;<small>request per second<\/small>', value: fixInt(nvram.block_wan_limit_icmp || 1, 1, 300, 5) } ] },
			null,
			{ title: 'Enable TCP SYN cookies', name: 'f_syncookies', type: 'checkbox', value: nvram.ne_syncookies != '0' },
			{ title: 'Enable DSCP Fix', name: 'f_DSCP_fix_enable', type: 'checkbox', value: nvram.DSCP_fix_enable != '0', suffix: ' &nbsp;<small>fixes Comcast incorrect DSCP<\/small>' },
			null,
			{ title: 'Allow DHCP spoofing', name: 'f_wan_dhcp_pass', type: 'checkbox', value: nvram.wan_dhcp_pass == 1 },
			{ title: 'Smart MTU black hole detection', name: 'f_fw_blackhole', type: 'checkbox', value: nvram.fw_blackhole == 1 },
			null,
			{ title: 'TCP MSS Clamping', name: 'f_tcp_clamp_disable', type: 'checkbox', value: nvram.tcp_clamp_disable != '1' },
			null,
			{ title: 'Bridge Gateway Isolation', name: 'fw_strict_input', type: 'select', options: [[0,'Disabled'],[1,'Enabled']], value: nvram.fw_strict_input, suffix: ' &nbsp;<small>Blocks devices from accessing gateway IPs on other bridges<\/small>' }
		];

		createFieldTable('', firewallFields);
	</script>
</div>

<div class="section-title">Router Service Blocking by LAN</div>
<div class="section">
	<small>Service selections apply only when Bridge Gateway Isolation is enabled and Admin Access is disabled for the LAN; DNS and DHCP are excluded. Additional port blocks apply independently. An automatically assigned UPnP HTTP control port cannot be matched. Scroll horizontally to see all columns.</small>
	<div class="firewall-matrix-scroll" role="region" aria-label="Scroll router service blocking matrix" tabindex="0">
		<script>
			W('<table class="tomato-grid firewall-matrix firewall-service-matrix" aria-label="Router service blocking by LAN"><thead><tr class="header"><th scope="col">LAN<\/th>');
			for (var service = 0; service < vlanServiceOptions.length; ++service)
				W('<th scope="col">'+escapeHTML(vlanServiceOptions[service].title)+'<\/th>');
			W('<th scope="col">Additional TCP ports<\/th><th scope="col">Additional UDP ports<\/th><\/tr><\/thead><tbody>');
			var serviceRows = 0;
			for (var bridgeId = 1; bridgeId <= MAX_BRIDGE_ID; ++bridgeId) {
				if (nvram['lan'+bridgeId+'_ifname'] != 'br'+bridgeId)
					continue;
				++serviceRows;
				var services = parseInt(nvram['lan'+bridgeId+'_fw_vlan_services'] || 0, 10) || 0;
				W('<tr><th scope="row">LAN'+bridgeId+' (br'+bridgeId+')<\/th>');
				for (var service = 0; service < vlanServiceOptions.length; ++service) {
					var option = vlanServiceOptions[service];
					var fieldName = 'f_fw_vlan'+bridgeId+'_'+option.id;
					W('<td><input type="checkbox" name="'+fieldName+'" id="_'+fieldName+'" aria-label="Block '+escapeHTML(option.title)+' on LAN'+bridgeId+'"'+((services & option.bit) ? ' checked="checked"' : '')+' onchange="verifyFields(this, 1)"><\/td>');
				}
				var protocols = ['tcp', 'udp'];
				for (var p = 0; p < protocols.length; ++p) {
					var protocol = protocols[p];
					var key = 'lan'+bridgeId+'_fw_block_'+protocol;
					W('<td><input type="text" name="'+key+'" id="_'+key+'" aria-label="Additional '+protocol.toUpperCase()+' ports to block on LAN'+bridgeId+'" value="'+escapeHTML(nvram[key] || '')+'" maxlength="128" onchange="verifyFields(this, 1)"><\/td>');
				}
				W('<\/tr>');
			}
			if (!serviceRows)
				W('<tr><td colspan="'+(vlanServiceOptions.length + 3)+'">No additional LANs configured.<\/td><\/tr>');
			W('<\/tbody><\/table>');
		</script>
	</div>
</div>

<!-- IPV6-BEGIN -->
<div class="section-title">IPv6 NAT</div>
<div class="section">
	<div class="firewall-matrix-scroll" role="region" aria-label="Scroll IPv6 NAT matrix" tabindex="0">
		<script>
			W('<table class="tomato-grid firewall-matrix firewall-nat-matrix" aria-label="IPv6 NAT by LAN"><thead><tr class="header"><th scope="col">LAN<\/th><th scope="col">WAN masquerading<\/th><th scope="col">Same-subnet SNAT<\/th><\/tr><\/thead><tbody>');
			var natRows = 0;
			for (var bridgeId = 0; bridgeId <= MAX_BRIDGE_ID; ++bridgeId) {
				if (!nvram['lan'+(bridgeId || '')+'_ifname'])
					continue;
				++natRows;
				W('<tr><th scope="row">LAN'+bridgeId+'<\/th>');
				W('<td><input type="checkbox" name="f_nat66_'+bridgeId+'" id="_f_nat66_'+bridgeId+'" aria-label="LAN'+bridgeId+' WAN masquerading"'+((nvram.ipv6_nat66_vlans & (1 << bridgeId)) ? ' checked="checked"' : '')+' onchange="verifyFields(this, 1)"><\/td>');
				W('<td><input type="checkbox" name="f_snat66_'+bridgeId+'" id="_f_snat66_'+bridgeId+'" aria-label="LAN'+bridgeId+' same-subnet SNAT"'+((nvram.ipv6_snat66_vlans & (1 << bridgeId)) ? ' checked="checked"' : '')+' onchange="verifyFields(this, 1)"><\/td><\/tr>');
			}
			if (!natRows)
				W('<tr><td colspan="3">No LANs configured.<\/td><\/tr>');
			W('<\/tbody><\/table>');
		</script>
	</div>
	<small>Both options use a current WAN IPv6 address. IPv6 forwarding is briefly blocked and existing IPv6 connections are cleared when the firewall or addresses change. IPv6 flow offloading is disabled. Traffic is blocked if the required WAN address or VLAN prefix is unavailable. Custom scripts must not flush IPv6 raw rules during firewall startup or remove managed IPv6 NAT and forwarding rules afterward.</small>
</div>
<!-- IPV6-END -->

/* TOMATO64-WIFI-BEGIN */
<div class="section-title">Routing/NAT Offloading</div>
<div class="section">
	<script>
		createFieldTable('', [
			{ title: 'Flow offloading type', name: 'flow_offloading', type: 'select', options: [[0,'None'],[1,'Software flow offloading'],[2,'Hardware flow offloading']], value: fixInt(nvram.flow_offloading, 0, 2, 0) }
/* TOMATO64-BRIDGER-BEGIN */
			, { title: 'Bridge offloading (bridger)', name: 'bridger_enable', type: 'select', options: [[0,'Disabled'],[1,'Enabled']], value: fixInt(nvram.bridger_enable, 0, 1, 0), suffix: ' &nbsp;<small>accelerates traffic between devices on the same LAN bridge, including LAN to WiFi<\/small>' }
/* TOMATO64-BRIDGER-END */
/* TOMATO64-WED-BEGIN */
			, { title: 'Wireless Ethernet Dispatch (WED)', name: 'wed_offloading', type: 'select', options: [[0,'Disabled'],[1,'Enabled']], value: fixInt(nvram.wed_offloading, 0, 1, 0), suffix: ' &nbsp;<small>requires Hardware flow offloading'
/* TOMATO64-BRIDGER-BEGIN */
				+ ' or Bridge offloading'
/* TOMATO64-BRIDGER-END */
				+ '<\/small>' }
/* TOMATO64-WED-END */
		]);
	</script>
</div>

<div class="section-title">Packet Steering</div>
<div class="section">
	<script>
		createFieldTable('', [
			{ title: 'Packet Steering', name: 'packet_steering', type: 'select', options: [[0,'Disabled'],[1,'Enabled'],[2,'Enabled (all CPUSs)']], value: nvram.packet_steering, suffix: ' &nbsp;<small>Enable packet steering across CPUs. May help or hinder network speed.<\/small>' },
			{ title: 'Steering Flows (RPS)*', multi: [
				{ name: 'steering_flows', type: 'select', options: [['0','none'],['128','128'],['256','256'],['custom','Custom']], value: nvram.steering_flows },
				{ name: 'steering_flows_custom', type: 'text', maxlen: 5, size: 5, value: nvram.steering_flows_custom },
				{ suffix: ' &nbsp;<small>Directs packet flows to specific CPUs where the local socket owner listens (the local service).<\/small>' } ] }
		]);
	</script>
	<div id="steering_note"><small><br>*&nbsp;Note: this setting is for local services on the device only (not for forwarding).</small></div>
</div>
/* TOMATO64-WIFI-END */

<!-- / / / -->

<div class="section-title">NAT</div>
<div class="section">
	<script>
		createFieldTable('', [
			{ title: 'NAT loopback', name: 'nf_loopback', type: 'select', options: [[0,'All'],[1,'Forwarded Only'],[2,'Disabled']], value: fixInt(nvram.nf_loopback, 0, 2, 1) },
/* FULLCONENAT-BEGIN */
			{ title: 'NAT target', name: 'ne_snat', type: 'select', options: [[0,'MASQUERADE'],[1,'SNAT'],[2,'FULLCONENAT']], value: nvram.ne_snat }
/* FULLCONENAT-END */
/* FULLCONENAT-NO-BEGIN */
			{ title: 'NAT target', name: 'ne_snat', type: 'select', options: [[0,'MASQUERADE'],[1,'SNAT']], value: nvram.ne_snat }
/* FULLCONENAT-NO-END */
		]);
	</script>
</div>

<!-- / / / -->

<div class="section-title">Multicast</div>
<div class="section">
	<script>
		var fields = [];
/* PROXY-BEGIN */
		fields.push({ title: 'Enable IGMP proxy', name: 'f_multicast', type: 'checkbox', value: nvram.multicast_pass == '1' });

/* TOMATO64-BEGIN */
		var upstreamOptions = [['', 'WAN (automatic)']], upstreamFound = !nvram.multicast_upstream;
		for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
			var p = i ? i : '', ifname = nvram['lan'+p+'_ifname'];
			if (ifname != 'br'+i) continue;
			upstreamOptions.push([ifname, 'LAN'+i+' ('+ifname+')']);
			if (ifname == nvram.multicast_upstream) upstreamFound = true;
		}
		if (!upstreamFound)
			upstreamOptions.push(['__missing__', 'Unavailable: '+escapeHTML(nvram.multicast_upstream)]);
		fields.push({ title: 'IGMP upstream interface', indent: 2, name: 'multicast_upstream', type: 'select', options: upstreamOptions, value: upstreamFound ? nvram.multicast_upstream : '__missing__' });
/* TOMATO64-END */

		for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
			var p = i ? i : '';
			fields.push({ title: 'LAN'+i, indent: 2, name: 'f_multicast_lan'+p, type: 'checkbox', value: (nvram['multicast_lan'+p] == '1') });
		}

		fields.push(
			{ title: 'Enable quickleave', indent: 2, name: 'f_multicast_quickleave', type: 'checkbox', value: (nvram.multicast_quickleave == '1') },
			{ title: '<a href="https://github.com/pali/igmpproxy" class="new_window">IGMP proxy<\/a><br>Custom configuration', name: 'multicast_custom', type: 'textarea', value: nvram.multicast_custom },
			null,
			{ title: 'Enable Udpxy', name: 'f_udpxy_enable', type: 'checkbox', value: (nvram.udpxy_enable == '1') },
			{ title: 'Upstream interface', indent: 2, name: 'f_udpxy_wanface', type: 'text', maxlen: 8, size: 8, value: nvram.udpxy_wanface, suffix: ' &nbsp;<small>leave empty for default<\/small>' }
		);

		for (var i = 0; i <= MAX_BRIDGE_ID; ++i) {
			var p = i ? i : '';
			fields.push({ title: 'LAN'+i, indent: 2, name: 'f_udpxy_lan'+p, type: 'checkbox', value: (nvram['udpxy_lan'+p] == '1') });
		}

		fields.push(
			{ title: 'Enable client statistics', indent: 2, name: 'f_udpxy_stats', type: 'checkbox', value: (nvram.udpxy_stats == '1') },
			{ title: 'Max clients', indent: 2, name: 'f_udpxy_clients', type: 'text', maxlen: 4, size: 6, value: fixInt(nvram.udpxy_clients || 3, 1, 5000, 3) },
			{ title: 'Udpxy port', indent: 2, name: 'f_udpxy_port', type: 'text', maxlen: 5, size: 7, value: fixPort(nvram.udpxy_port, 4022) },
			null
		);
/* PROXY-END */
/* EMF-BEGIN */
		fields.push({ title: 'Efficient Multicast Forwarding (IGMP Snooping)', name: 'f_emf', type: 'checkbox', value: nvram.emf_enable != '0', suffix: ' &nbsp;<small>Please refer to the wiki<\/small>' });
/* EMF-END */
		fields.push({ title: 'Force IGMPv2', name: 'f_force_igmpv2', type: 'checkbox', value: nvram.force_igmpv2 != '0' });
		createFieldTable('', fields);
	</script>
</div>

<!-- / / / -->

<script>writeToggleSectionTitle('Notes', 'notes');</script>
<div class="section" id="sesdiv_notes" style="display:none">
	<i>Firewall:</i><br>
	<ul>
		<li><b>WAN interfaces respond to Ping and Traceroute</b> - Allow these probes to the router from the WAN. Optionally limit the number of requests per second.</li>
		<li><b>Enable TCP SYN cookies</b> - Help protect the router against TCP SYN floods. <b>Enable DSCP Fix</b> resets incoming DSCP markings for connections affected by incorrect markings.</li>
		<li><b>Allow DHCP spoofing</b> - Accept/process packets from DHCP servers whose IP is different from the one advertised within the DHCP messages. This is often categorized as an attack (DHCP spoofing) but could be a genuine scenario in some rare cases. Enabling the option lowers the security level.</li>
		<li><b>Smart MTU black hole detection</b> - Read more <a href="https://blog.cloudflare.com/path-mtu-discovery-in-practice/" class="new_window">HERE</a>.</li>
		<li><b>TCP MSS Clamping</b> - Adjust the TCP maximum segment size to the path MTU for forwarded connections, which can help when packets are too large for a WAN or VPN link.</li>
		<li><b>Bridge Gateway Isolation</b> - Prevent clients on one LAN from accessing the router's IPv4 gateway addresses on other LANs. It does not configure access between clients on different LANs; use <a href="advanced-access.asp">Advanced &gt; LAN Access</a> for those rules.</li>
		<li><b>LANx services to block</b> - Select router services to block for that LAN. These selections apply only when Bridge Gateway Isolation is enabled and Admin Access is disabled for that LAN. Under those conditions, the router's web administration and SSH ports are also blocked; DNS and DHCP are excluded from these service selections. An automatically assigned UPnP HTTP control port cannot be matched.</li>
		<li><b>Additional router TCP/UDP ports to block</b> - Block access to the specified router ports from that LAN, regardless of Bridge Gateway Isolation or Admin Access. These fields affect IPv4 and IPv6 input to the router, not traffic forwarded to other devices. Enter up to 10 comma-separated ports or ranges, for example <code>22,80,17500-17600</code>. Each field supports 15 slots: a port uses one slot and a range uses two. Leave a field empty to add no extra blocks for that protocol.</li>
	</ul>
<!-- IPV6-BEGIN -->
	<i>IPv6 NAT:</i><br>
	<ul>
		<li><b>LANx WAN masquerading</b> - Replace the source IPv6 address of traffic forwarded from the selected LAN to the WAN with a current WAN IPv6 address. This hides the original source address from the destination, but does not replace firewall access rules.</li>
		<li><b>LANx same-subnet SNAT</b> - Replace the source address with a current WAN IPv6 address for traffic routed through the router between addresses in the same LAN prefix. This can make replies return through the router for destination NAT reflection. It does not affect traffic sent directly between devices.</li>
		<li>The two options are independent and can be selected separately for each LAN. For destination NAT reflection, also add a rule for the clients' LAN under <a href="forward-basic-ipv6.asp">Port Forwarding &gt; Basic IPv6</a>.</li>
		<li>Both options require a usable WAN IPv6 address; same-subnet SNAT also requires a usable LAN prefix. If either is unavailable, traffic is blocked to avoid forwarding it untranslated. When the prefix is unavailable for same-subnet SNAT, IPv6 forwarding to that LAN is blocked.</li>
		<li>Address changes trigger a firewall rebuild. IPv6 forwarding is briefly blocked and existing IPv6 connections are cleared during the rebuild; IPv6 flow offloading is disabled while either option is enabled. If a failure disables IPv6 forwarding, check the firewall notice and system log; a reboot may be required.</li>
		<li>Custom firewall scripts must not flush IPv6 raw rules during firewall startup or remove managed IPv6 NAT and forwarding rules afterward.</li>
	</ul>
<!-- IPV6-END -->
/* TOMATO64-WIFI-BEGIN */
	<i>Routing/NAT Offloading and Packet Steering:</i><br>
	<ul>
		<li><b>Flow offloading type</b> - Choose whether supported routed flows use software or hardware acceleration. <b>Bridge offloading</b>, where available, accelerates traffic between devices on the same LAN bridge. <b>Wireless Ethernet Dispatch (WED)</b>, where available, requires hardware flow offloading or bridge offloading and may require a reboot when changed.</li>
		<li><b>Packet Steering</b> - Distribute packet processing across CPUs; performance depends on the device and workload. <b>Steering Flows (RPS)</b> controls flows for services running on the router, not forwarded traffic.</li>
	</ul>
/* TOMATO64-WIFI-END */
	<i>NAT:</i><br>
	<ul>
		<li><b>NAT loopback</b> - Controls whether LAN clients can use the router's WAN IPv4 address to reach services via the router. <b>All</b> permits loopback generally, <b>Forwarded Only</b> limits it to forwarded ports, and <b>Disabled</b> disables loopback.</li>
		<li><b>NAT target</b> - Select the IPv4 source NAT method. MASQUERADE uses the outgoing interface address, while SNAT uses the WAN address determined when the firewall is built. Where available, FULLCONENAT uses full-cone mapping for UDP; other protocols behave like MASQUERADE.</li>
	</ul>
<!-- PROXY-BEGIN -->
	<i>IGMP proxy:</i><br>
	<ul>
		<li><b>LANx</b> - Add the corresponding brx interface to igmp.conf (Ex.: phyint br0 downstream ratelimit 0 threshold 1).</li>
<!-- TOMATO64-BEGIN -->
		<li><b>IGMP upstream interface</b> - Select WAN or a LAN bridge. A LAN upstream allows IPv4 multicast UDP forwarding to the selected downstream bridges, even when inter-bridge access is blocked.</li>
<!-- TOMATO64-END -->
		<li><b>Enable quickleave</b> - Send a Leave IGMP message upstream as soon as it receives a Leave message for any downstream interface.</li>
		<li><b>Custom configuration</b> - Use custom config for IGMP proxy instead of tomato default config. You must define one (or more) upstream interface(s) and one or more downstream interfaces. Refer to the <a href="https://github.com/pali/igmpproxy/blob/master/igmpproxy.conf" class="new_window">IGMP proxy example configuration</a> and <a href="https://github.com/pali/igmpproxy/commit/b55e0125c79fc9dbc95c6d6ab1121570f0c6f80f" class="new_window">IGMP proxy commit b55e0125c79fc9d</a> for details.</li>
		<li><b>Note</b> - You can use your own custom config file (/etc/igmp.alt).</li>
		<li><b>Other hints</b> - For error messages please check the <a href="status-log.asp">log file</a>.</li>
		<li><b>Hidden settings (only optional)</b> - To define sources for multicasting and IGMP data you can use NVRAM variable <b>multicast_altnet_1</b>, <b>multicast_altnet_2</b> and <b>multicast_altnet_3</b> without using a (complete) custom configuration. Format: a.b.c.d/n (Example: 10.0.0.0/16).</li>
	</ul>
	<i>Udpxy:</i><br>
	<ul>
		<li><b>Upstream interface</b> - As one use case for it is to access IPTV which is often delivered via multicast by the ISP but outside of the (PPPoE,etc) session.</li>
		<li><b>LANx</b> - Select one corresponding brx interface to listen on.</li>
		<li><b>Status</b> - To display udpxy status, please go to http://lanaddress:port/status/.</li>
		<li><b>Other hints</b> - If Udpxy is enabled and no interface is selected default address (0.0.0.0) will be used.</li>
	</ul>
<!-- PROXY-END -->
</div>

<!-- / / / -->

<script>writeFooter();</script>

</td></tr>
</table>
</form>
<script>insOvl();verifyFields(null, true);</script>
</body>
</html>
