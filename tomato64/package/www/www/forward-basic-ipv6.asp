<!DOCTYPE html>
<!--
	Tomato GUI
	Copyright (C) 2006-2010 Jonathan Zarate
	http://www.polarcloud.com/tomato/

	For use with Tomato Firmware only.
	No part of this file may be used without permission.
-->
<html lang="en-GB">
<head>
<meta http-equiv="content-type" content="text/html;charset=utf-8">
<meta name="robots" content="noindex,nofollow">
<title>[<% ident(); %>] Forwarding: Basic IPv6</title>
<link rel="stylesheet" type="text/css" href="tomato.css?r=@GIT_HASH@">
<% css(); %>
<script src="isup.jsx?_http_id=<% nv(http_id); %>"></script>
<script src="tomato.js?r=@GIT_HASH@"></script>
<script src="grid-backup.js?r=@GIT_HASH@"></script>

<script>

//	<% nvram("ipv6_portforward,ipv6_dnat,lan_ifname,t_model_name,os_version,geo_zone1_name,geo_zone1_countries,geo_zone2_name,geo_zone2_countries,geo_zone3_name,geo_zone3_countries,geo_zone4_name,geo_zone4_countries,geo_zone5_name,geo_zone5_countries,geo_zone6_name,geo_zone6_countries,geo_zone7_name,geo_zone7_countries,geo_zone8_name,geo_zone8_countries"); %>

var geoZoneOptions = [[0, 'None']];
for (var geoZone = 1; geoZone <= 8; ++geoZone) {
	var geoName = nvram['geo_zone'+geoZone+'_name'] || '';
	var geoCountries = nvram['geo_zone'+geoZone+'_countries'] || '';
	var geoLabel = geoName ? escapeHTML(geoName) : 'Zone '+geoZone;
	geoZoneOptions.push([geoZone, geoLabel+(geoCountries ? ' ('+escapeHTML(geoCountries)+')' : ' (not configured)')]);
}

function geoZoneLabel(id) {
	for (var i = 0; i < geoZoneOptions.length; ++i) {
		if (geoZoneOptions[i][0] == id)
			return geoZoneOptions[i][1];
	}
	return 'Zone '+id;
}

function show() {
	showNotice(isup.notice_ip6tables);
}

var fog = new TomatoGrid();

fog.setup = function() {
	this.init('fo-grid6', 'sort', 100, [
		{ type: 'checkbox', prefix: '<div class="centered">', suffix: '<\/div>' },
		{ type: 'select', options: [[1, 'TCP'],[2, 'UDP'],[3,'Both']] },
		{ type: 'text', maxlen: 140 },
		{ type: 'text', maxlen: 140 },
		{ type: 'text', maxlen: 16 },
		{ type: 'text', maxlen: 32 },
		{ type: 'select', options: geoZoneOptions }]);
	this.headerSet(['On','Protocol','Src Address','Dest Address','Dest Ports','Description','Geo Zone']);
	var nv = nvram.ipv6_portforward.split('>');
	for (var i = 0; i < nv.length; ++i) {
		var raw = nv[i].split('<');
		var zone = '0';

		if (raw.length == 7 && /^[0-8]$/.test(raw[6]))
			zone = raw.pop();
		else if (raw.length != 6)
			continue;

		var r = raw.join('<').match(/^(\d)<(\d)<(.*)<(.*)<(.+?)<(.*)$/);
		if (r) {
			r[1] *= 1;
			r[2] *= 1;
			r[5] = r[5].replace(/:/g, '-');

			fog.insertData(-1, r.slice(1, 7).concat([zone]));
		}
	}
	fog.sort(5);
	fog.showNewEditor();
}

fog.resetNewEditor = function() {
	var f = fields.getAll(this.newEditor);
	f[0].checked = 1;
	f[1].selectedIndex = 0;
	f[2].value = '';
	f[3].value = '';
	f[4].value = '';
	f[5].value = '';
	f[6].selectedIndex = 0;
	ferror.clearAll(fields.getAll(this.newEditor));
}

fog.dataToView = function(data) {
	return [(data[0] != '0') ? '&#x2b50' : '', ['TCP', 'UDP', 'Both'][data[1] - 1], (data[2].match(/(.+)-(.+)/)) ? (RegExp.$1 + ' -<br>' + RegExp.$2) : data[2], data[3], data[4], data[5], geoZoneLabel(data[6])];
}

fog.fieldValuesToData = function(row) {
	var f = fields.getAll(row);

	return [f[0].checked ? 1 : 0,f[1].value,f[2].value,f[3].value,f[4].value,f[5].value,f[6].value];
}

fog.sortCompare = function(a, b) {
	var col = this.sortColumn;
	var da = a.getRowData();
	var db = b.getRowData();
	var r;

	switch (col) {
	case 0:
	case 1:
	case 4:
	case 6:
		r = cmpInt(da[col], db[col]);
		break;
	default:
		r = cmpText(da[col], db[col]);
		break;
	}

	return this.sortAscending ? r : -r;
}

fog.verifyFields = function(row, quiet) {
	var f = fields.getAll(row);

	f[2].value = f[2].value.trim();
	if ((f[2].value.length) && (!_v_iptaddr(f[2], quiet, 0, 0, 1)))
		return 0;

	f[3].value = f[3].value.trim();	
	if ((f[3].value.length) && !v_hostname(f[3], 1)) {
		if (!_v_iptaddr(f[3], quiet, 0, 0, 1))
			return 0;
	}

	if (!v_iptport(f[4], quiet))
		return 0;

	f[5].value = f[5].value.replace(/>/g, '_');
	if (!v_nodelim(f[5], quiet, 'Description'))
		return 0;

	if (!/^[0-8]$/.test(f[6].value))
		return 0;

	return 1;
}

function srcSort(a, b) {
	if (a[2].length)
		return -1;
	if (b[2].length)
		return 1;

	return 0;
}

var dnatSources = [['wan', 'WAN']];
for (var bridge = 0; bridge <= MAX_BRIDGE_ID; ++bridge) {
	if (nvram['lan'+(bridge || '')+'_ifname'])
		dnatSources.push([String(bridge), 'LAN'+bridge]);
}
var dnat = new TomatoGrid();
dnat.setup = function() {
	this.init('dnat-grid6', 'sort', 100, [
		{ type: 'checkbox' },
		{ type: 'select', options: dnatSources },
		{ type: 'text', maxlen: 45 },
		{ type: 'text', maxlen: 5 },
		{ type: 'select', options: [['tcp', 'TCP'], ['udp', 'UDP'], ['both', 'Both']] },
		{ type: 'text', maxlen: 45 },
		{ type: 'text', maxlen: 5 },
		{ type: 'select', options: geoZoneOptions },
		{ type: 'text', maxlen: 32 }]);
	this.headerSet(['On', 'Source', 'Router IPv6', 'External port', 'Protocol', 'Destination IPv6', 'Destination port', 'Geo Zone', 'Description']);
	var rows = nvram.ipv6_dnat.split('>');
	for (var i = 0; i < rows.length; i++) {
		var row = rows[i].split('<');
		if (row.length == 9)
			this.insertData(-1, row);
	}
	this.recolor();
	this.showNewEditor();
	this.resetNewEditor();
}
dnat.resetNewEditor = function() {
	var f = fields.getAll(this.newEditor);
	f[0].checked = true;
	f[1].selectedIndex = 0;
	f[2].value = f[3].value = f[5].value = f[6].value = f[8].value = '';
	f[4].selectedIndex = f[7].selectedIndex = 0;
	ferror.clearAll(f);
}
dnat.dataToView = function(data) {
	return [data[0] != '0' ? '&#x2b50' : '', data[1] == 'wan' ? 'WAN' : 'LAN'+escapeHTML(data[1]),
		escapeHTML(data[2]), escapeHTML(data[3]), escapeHTML(data[4]), escapeHTML(data[5]),
		escapeHTML(data[6]), geoZoneLabel(data[7]), escapeHTML(data[8])];
}
dnat.fieldValuesToData = function(row) {
	var f = fields.getAll(row);
	return [f[0].checked ? 1 : 0, f[1].value, f[2].value, f[3].value, f[4].value,
		f[5].value, f[6].value, f[7].value, f[8].value];
}
dnat.dataToFieldValues = function(data) {
	return [data[0] != '0' ? 'checked' : '', data[1], data[2], data[3], data[4],
		data[5], data[6], data[7], data[8]];
}
dnat.verifyFields = function(row, quiet) {
	var f = fields.getAll(row);
	for (var i = 2; i <= 5; i += 3) {
		f[i].value = f[i].value.trim();
		if (!v_ipv6_addr(f[i], quiet))
			return 0;
		if (f[i].value == '::' || f[i].value == '::1' || /^(ff|fe[89ab])/i.test(f[i].value)) {
			ferror.set(f[i], 'Enter a unicast, non-link-local IPv6 address', quiet);
			return 0;
		}
	}
	if (!v_port(f[3], quiet) || !v_port(f[6], quiet))
		return 0;
	f[8].value = f[8].value.replace(/>/g, '_');
	return v_nodelim(f[8], quiet, 'Description');
}

function save() {
	if (fog.isEditing() || dnat.isEditing())
		return;

	var data = fog.getAllData().sort(srcSort);
	var s = '';
	for (var i = 0; i < data.length; ++i) {
		data[i][4] = data[i][4].replace(/-/g, ':');
		s += data[i].join('<') + '>';
	}
	var fom = E('t_fom');
	fom.ipv6_portforward.value = s;
	var rules = dnat.getAllData();
	fom.ipv6_dnat.value = '';
	for (var j = 0; j < rules.length; j++)
		fom.ipv6_dnat.value += rules[j].join('<') + '>';

	form.submit(fom, 1, 'tomato.cgi');
}

function init() {
	fog.recolor();
	fog.resetNewEditor();
	dnat.setup();
	up.initPage(250, 5);
}
</script>
</head>

<body onload="init()">
<form id="t_fom" method="post" action="javascript:{}">
<table id="container">
<tr><td colspan="2" id="header">
	<div class="title"><a href="/">Tomato64</a></div>
	<div class="version">Version <% version(); %> on <% nv("t_model_name"); %><span class="blinking bl2"><script><% anonupdate(); %> anon_update()</script>&nbsp;</span></div>
</td></tr>
<tr id="body"><td id="navi"><script>navi()</script></td>
<td id="content">
<div id="ident"><% ident(); %> | <script>wikiLink();</script></div>

<!-- / / / -->

<input type="hidden" name="_nextpage" value="forward-basic-ipv6.asp">
<input type="hidden" name="_service" value="firewall-restart">
<input type="hidden" name="ipv6_portforward">
<input type="hidden" name="ipv6_dnat">

<!-- / / / -->

<div class="section-title">IPv6 Port Forwarding</div>
<div class="section">
	<div class="tomato-grid" id="fo-grid6"></div>
	<script>writeGridButtons();</script>
</div>

<div class="section-title">IPv6 Destination NAT</div>
<div class="section">
	<div class="tomato-grid" id="dnat-grid6"></div>
	<script>writeGridButtons();</script>
</div>

<!-- / / / -->

<div class="section-title">Notes</div>
<div class="section">
	<b>IPv6 Port Forwarding</b> opens access to ports on machines inside the LAN, but does <b>not</b> re-map ports:
	<ul>
		<li><b>Src Address</b> <i>(optional)</i> - Forward only if from this address. Ex: "2001:4860:800b::/48", "me.example.com".</li>
		<li><b>Dest Address</b> <i>(optional)</i> - The destination address inside the LAN.</li>
		<li><b>Dest Ports</b> - The ports to be opened for forwarding. Ex: "2345", "200,300", "200-300,400".</li>
		<li><b>Geo Zone</b> <i>(optional)</i> - Allow this forward only from addresses in the selected country zone. Configure zones under <b>Advanced &gt; Geoblocking</b>.</li>
	</ul>
	<b>IPv6 Destination NAT</b> redirects connections addressed to the router to an internal IPv6 address and port:
	<ul>
		<li><b>On</b> enables the rule. Select <b>Source</b> as the interface on which connections arrive: WAN or a specific LAN. Add a separate rule for each source interface.</li>
		<li><b>Router IPv6</b> is the exact IPv6 address clients connect to. Enter it manually and ensure traffic for it reaches this router. It is not automatically assigned or updated when addresses change.</li>
		<li><b>External port</b> and <b>Protocol</b> identify the incoming service. Enter one port and select TCP, UDP, or Both.</li>
		<li><b>Destination IPv6</b> and <b>Destination port</b> identify the internal server and its service port. The destination port may differ from the external port. Both IPv6 addresses must be unicast, non-link-local addresses; update the rule if either address changes.</li>
		<li><b>Geo Zone</b> optionally restricts clients by source country. Configure the zone under <b>Advanced &gt; Geoblocking</b>. <b>Description</b> is an optional label.</li>
		<li>For example, a WAN TCP rule with router address <code>2001:db8::1</code> and external port <code>8443</code> can redirect to <code>2001:db8:1::10</code> on port <code>443</code>. Replace these example addresses with addresses on your network.</li>
		<li>For clients on the same subnet as the server, add a rule for their LAN and enable that LAN's <b>same-subnet SNAT</b> under <a href="advanced-firewall.asp">Advanced &gt; Firewall</a>. SNAT requires a usable WAN IPv6 address and LAN prefix.</li>
	</ul>
	Click <b>Add</b> to add each rule, then <b>Save</b> to apply the configuration.
</div>

<!-- / / / -->

<div id="notice_container" style="display:none">&nbsp;</div>

<!-- / / / -->

<script>writeFooter();</script>

</td></tr>
</table>
</form>
<script>insOvl();fog.setup();</script>
</body>
</html>
