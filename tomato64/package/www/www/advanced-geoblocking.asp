<!DOCTYPE html>
<!--
	Tomato GUI
	For use with Tomato Firmware only.
-->
<html lang="en-GB">
<head>
<meta http-equiv="content-type" content="text/html;charset=utf-8">
<meta name="robots" content="noindex,nofollow">
<title>[<% ident(); %>] Advanced: Geoblocking</title>
<link rel="stylesheet" type="text/css" href="tomato.css?r=@GIT_HASH@">
<% css(); %>
<script src="tomato.js?r=@GIT_HASH@"></script>

<script>
//	<% nvram("geo_block_zones,geo_zone_refresh_hours,geo_zone1_name,geo_zone1_countries,geo_zone2_name,geo_zone2_countries,geo_zone3_name,geo_zone3_countries,geo_zone4_name,geo_zone4_countries,geo_zone5_name,geo_zone5_countries,geo_zone6_name,geo_zone6_countries,geo_zone7_name,geo_zone7_countries,geo_zone8_name,geo_zone8_countries"); %>

function verifyFields(focused, quiet) {
	for (var i = 1; i <= 8; ++i) {
		var name = E('_geo_zone'+i+'_name');
		var countries = E('_geo_zone'+i+'_countries');
		name.value = name.value.trim();
		countries.value = countries.value.toUpperCase().replace(/\s/g, '');
		ferror.clear(name);
		ferror.clear(countries);

		if (!!name.value != !!countries.value) {
			ferror.set(name.value ? countries : name, 'Enter both a zone name and at least one country code, or leave both empty.', quiet);
			return 0;
		}
		if (name.value && !/^[A-Za-z0-9][A-Za-z0-9 _-]{0,23}$/.test(name.value)) {
			ferror.set(name, 'Use 1-24 letters, numbers, spaces, underscores or hyphens; start with a letter or number.', quiet);
			return 0;
		}
		if (countries.value && !/^([A-Z]{2})(,[A-Z]{2})*$/.test(countries.value)) {
			ferror.set(countries, 'Enter comma-separated two-letter country codes, for example US,CA,MX.', quiet);
			return 0;
		}
		if (countries.value) {
			var codes = countries.value.split(',');
			var seen = {};
			for (var j = 0; j < codes.length; ++j) {
				if (seen[codes[j]]) {
					ferror.set(countries, 'Each country code may appear only once in a zone.', quiet);
					return 0;
				}
				seen[codes[j]] = 1;
			}
		}
		ferror.clear(E('_geo_block_zone'+i));
		if (E('_geo_block_zone'+i).checked && (!name.value || !countries.value)) {
			ferror.set(E('_geo_block_zone'+i), 'Configure this zone name and country codes before enabling global blocking.', quiet);
			return 0;
		}
	}
	return 1;
}

function save() {
	if (!verifyFields(null, false)) return;

	var fom = E('t_fom');
	var blockZones = [];
	for (var i = 1; i <= 8; ++i) {
		if (E('_geo_block_zone'+i).checked)
			blockZones.push(i);
	}
	E('_geo_block_zones').value = blockZones.join(',');
	form.submit(fom, 1, 'tomato.cgi');
}

function init() {
	var rows = '';
	var blockRows = '';
	var selectedBlockZones = ','+(nvram.geo_block_zones || '').replace(/\s/g, '')+',';
	var refreshHours = nvram.geo_zone_refresh_hours || '24';
	if (['6', '12', '24', '48', '72', '168', '336', '720'].indexOf(refreshHours) < 0)
		refreshHours = '24';
	E('_geo_zone_refresh_hours').value = refreshHours;
	for (var i = 1; i <= 8; ++i) {
		var name = nvram['geo_zone'+i+'_name'] || '';
		var countries = nvram['geo_zone'+i+'_countries'] || '';
		rows += '<tr><td>Zone '+i+'</td><td><input type="text" name="geo_zone'+i+'_name" id="_geo_zone'+i+'_name" maxlength="24" size="24" value="'+escapeHTML(name)+'"></td><td><input type="text" name="geo_zone'+i+'_countries" id="_geo_zone'+i+'_countries" maxlength="96" size="40" value="'+escapeHTML(countries)+'"></td></tr>';
		blockRows += '<tr><td><input type="checkbox" id="_geo_block_zone'+i+'" onchange="verifyFields(this, 1)"'+(selectedBlockZones.indexOf(','+i+',') >= 0 ? ' checked="checked"' : '')+'></td><td><label for="_geo_block_zone'+i+'">Zone '+i+': '+(name ? escapeHTML(name) : 'Unnamed')+(countries ? ' ('+escapeHTML(countries)+')' : ' (not configured)')+'</label></td></tr>';
	}
	elem.setInnerHTML('geo-zones', rows);
	elem.setInnerHTML('global-block-zones', blockRows);
	up.initPage(250, 5);
}
</script>
</head>

<body>
<form id="t_fom" method="post" action="javascript:{}">
<table id="container">
<tr><td colspan="2" id="header">
	<div class="title"><a href="/">Tomato64</a></div>
	<div class="version">Version <% version(); %> on <% nv("t_model_name"); %><span class="blinking bl2"><script><% anonupdate(); %> anon_update()</script>&nbsp;</span></div>
</td></tr>
<tr id="body"><td id="navi"><script>navi()</script></td>
<td id="content">
<div id="ident"><% ident(); %> | <script>wikiLink();</script></div>

<input type="hidden" name="_nextpage" value="advanced-geoblocking.asp">
<input type="hidden" name="_service" value="firewall-restart">

<div class="section-title">Geoblocking Zones</div>
<div class="section">
	<p>Define up to eight named country zones, then select them on port-forward rules or VPN servers to allow only source addresses in a zone, or select zones below for global blocking.</p>
	<table class="fields">
		<thead><tr><th>Zone</th><th>Name</th><th>Country Codes</th></tr></thead>
		<tbody id="geo-zones"></tbody>
	</table>
</div>

<div class="section-title">Global WAN Blocking</div>
<div class="section">
	<p>Block inbound WAN traffic from the selected zones on all ports and protocols, including traffic to the router and forwarded ports. Configure the zone name and country codes before selecting it.</p>
	<table class="fields">
		<thead><tr><th>Block</th><th>Zone</th></tr></thead>
		<tbody id="global-block-zones"></tbody>
	</table>
	<input type="hidden" name="geo_block_zones" id="_geo_block_zones" value="">
</div>

<div class="section-title">Zone Data Refresh</div>
<div class="section">
	<table class="fields">
		<tr>
			<th><label for="_geo_zone_refresh_hours">Refresh interval</label></th>
			<td>
				<select name="geo_zone_refresh_hours" id="_geo_zone_refresh_hours">
					<option value="6">6 hours</option>
					<option value="12">12 hours</option>
					<option value="24">1 day</option>
					<option value="48">2 days</option>
					<option value="72">3 days</option>
					<option value="168">7 days</option>
					<option value="336">14 days</option>
					<option value="720">30 days</option>
				</select>
				<span class="hint">The updater checks every 6 hours; a download can occur up to 6 hours after this interval elapses.</span>
			</td>
		</tr>
	</table>
</div>

<div class="section-title">Notes</div>
<div class="section">
	<ul>
		<li>Use comma-separated two-letter country codes, such as <code>US,CA,MX</code>. Country codes are matched against IPdeny country lists.</li>
		<li>IPv4 and IPv6 ranges are downloaded over HTTPS according to the refresh interval above. Failed downloads are retried with an increasing delay, up to six hours. A missing or invalid zone range blocks selected forwards, VPN listeners, and router services until valid data is available.</li>
		<li>Set a forward, VPN server, or router service's Geo Zone to <b>None</b> to leave that individual rule or service unrestricted; other selections are unaffected.</li>
		<li>After a firewall restart, selected-zone traffic remains blocked while ranges are loaded from cache or downloaded in the background. This avoids delaying firewall startup; <b>None</b> is unaffected.</li>
		<li>Global blocking uses the same country-zone sets and does not match while a selected set is empty or its ranges are unavailable.</li>
		<li>To add custom ranges, create an executable <code>/jffs/scripts/netzones</code> script. It runs for each zone and family whenever that set is rebuilt, so it may run more than once during an update. Keep it deterministic and limit changes to the temporary set: <code>$1</code> is the zone number, <code>$2</code> is <code>inet</code> or <code>inet6</code>, and <code>$3</code> is the temporary ipset name. Add entries with <code>ipset -exist add "$3" &lt;CIDR&gt;</code>. The hook runs only after all configured country ranges are available; it cannot substitute for missing ranges. A non-zero exit leaves that zone blocked.</li>
		<li>On VPN server pages, <b>Incoming Geo Zone</b> filters WAN connections to OpenVPN, WireGuard, PPTP, and Tinc listeners. IPv6 filtering is applied where supported and enabled.</li>
		<li>Remote web management, SSH, FTP, and Nginx have their own <b>Incoming Geo Zone</b> setting on their configuration pages. IPv6 filtering is applied where the service accepts IPv6 connections.</li>
	</ul>
</div>
<script>writeFooter();</script>
</td></tr>
</table>
</form>
<script>init();insOvl();verifyFields(null, true);</script>
</body>
</html>
