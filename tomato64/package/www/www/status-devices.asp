<!DOCTYPE html>
<!--
	Tomato GUI
	Copyright (C) 2006-2010 Jonathan Zarate
	http://www.polarcloud.com/tomato/

	Tomato VLAN GUI
	Copyright (C) 2011 Augusto Bott

	For use with Tomato Firmware only.
	No part of this file may be used without permission.
-->
<html lang="en-GB">
<head>
<meta http-equiv="content-type" content="text/html;charset=utf-8">
<meta name="robots" content="noindex,nofollow">
<title>[<% ident(); %>] Status: Device List</title>
<link rel="stylesheet" type="text/css" href="tomato.css?r=@GIT_HASH@">
<% css(); %>
<script src="tomato.js?r=@GIT_HASH@"></script>
<script src="wireless.jsx?_http_id=<% nv(http_id); %>"></script>

<script>

/* IPV6-BEGIN */
var ipv6_neigh = [];
var ipv6_dhcp = [];
var ipv6_wan_ifname = '';
var ipv6_neigh_display = [];
var ipv6_ra_cache_boot_id = '';
var ipv6_ra_cache_loaded_boot_id = null;
// Retain observed SLAAC neighbors after the router's neighbor-cache entry expires.
var ipv6_ra_cache = null;
var ipv6_ra_cache_key = 'status_devices_ipv6_ra_cache';
var ipv6_ra_cache_boot_id_key = 'status_devices_ipv6_ra_cache_boot_id';
var ipv6_ra_cache_save_time = 0;

function ipv6RaCacheTtl() {
	var seconds;
	var hours = parseInt(nvram.ipv6_lease_time, 10);
	// NDP does not expose a client's privacy-address lifetime; use the configured DHCPv6 lease duration.
	if (nvram.ipv6_service == 'native-pd') {
		seconds = parseInt(nvram.ipv6_pd_pltime, 10);
		if (!isFinite(seconds) || seconds < 120 || seconds > 30 * 24 * 60 * 60)
			seconds = 120;
		return seconds * 1000;
	}
	if (!isFinite(hours) || hours < 1 || hours > 720)
		hours = 12;
	return hours * 60 * 60 * 1000;
}

function isIPv6Address(ip) {
	return (typeof ip == 'string') && (ip.indexOf(':') != -1) && /^[0-9a-f:]+$/i.test(ip);
}

function isIPv6Neighbor(entry) {
	return Array.isArray(entry) && isIPv6Address(entry[0]) &&
	       /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(entry[1]) &&
	       /^[a-z0-9_.-]{1,15}$/i.test(entry[2]);
}

function buildIPv6NeighborDisplay() {
	var now = Date.now();
	var cache, storedBootId, leases = {}, live = {}, display = [], changed = false;
	var i, a, key, cached, raEnabled = (nvram.ipv6_service != '' && nvram.ipv6_radvd == '1');
	var cacheTtl = ipv6RaCacheTtl();

	if (!ipv6_ra_cache_boot_id) {
		ipv6_ra_cache = {};
		ipv6_ra_cache_loaded_boot_id = null;
		try {
			window.localStorage.removeItem(ipv6_ra_cache_key);
			window.localStorage.removeItem(ipv6_ra_cache_boot_id_key);
		}
		catch (ex) {
			if (window.console && console.warn)
				console.warn('status-devices: unable to clear cached IPv6 neighbors without a router boot ID', ex);
		}
	}
	else if (ipv6_ra_cache_loaded_boot_id != ipv6_ra_cache_boot_id) {
		ipv6_ra_cache = {};
		try {
			storedBootId = window.localStorage.getItem(ipv6_ra_cache_boot_id_key);
			if (storedBootId == ipv6_ra_cache_boot_id) {
				cache = window.localStorage.getItem(ipv6_ra_cache_key);
				if (cache)
					ipv6_ra_cache = JSON.parse(cache);
				if (!ipv6_ra_cache || (typeof ipv6_ra_cache != 'object') || Array.isArray(ipv6_ra_cache))
					ipv6_ra_cache = {};
			}
			else {
				window.localStorage.removeItem(ipv6_ra_cache_key);
				changed = true;
			}
			window.localStorage.setItem(ipv6_ra_cache_boot_id_key, ipv6_ra_cache_boot_id);
		}
		catch (ex) {
			ipv6_ra_cache = {};
			changed = true;
			if (window.console && console.warn)
				console.warn('status-devices: unable to load cached IPv6 neighbors', ex);
		}
		ipv6_ra_cache_loaded_boot_id = ipv6_ra_cache_boot_id;
	}

	for (i = 0; i < ipv6_dhcp.length; ++i) {
		if (Array.isArray(ipv6_dhcp[i]) && isIPv6Address(ipv6_dhcp[i][0]))
			leases[ipv6_dhcp[i][0]] = 1;
	}

	if (!raEnabled && Object.keys(ipv6_ra_cache).length) {
		ipv6_ra_cache = {};
		changed = true;
	}

	for (i = 0; i < ipv6_neigh.length; ++i) {
		a = ipv6_neigh[i];
		if (!isIPv6Neighbor(a))
			continue;

		key = a[2] + '|' + a[0];
		live[key] = 1;
		// Prefer a lease match; other neighbors on RA-enabled LANs are treated as SLAAC.
		if (leases[a[0]]) {
			if (ipv6_ra_cache[key]) {
				delete ipv6_ra_cache[key];
				changed = true;
			}
			display.push({ entry: a, type: 'DHCP', lastSeen: now, active: true });
		}
		else if (raEnabled && a[2].indexOf('br') == 0 && a[2] != ipv6_wan_ifname) {
			cached = ipv6_ra_cache[key];
			if (!cached || !isIPv6Neighbor(cached.entry) || !isFinite(cached.lastSeen) ||
			    now - cached.lastSeen >= 60000 ||
			    cached.entry[1] != a[1] || cached.entry[3] != a[3]) {
				ipv6_ra_cache[key] = { entry: a, lastSeen: now };
				changed = true;
			}
			display.push({ entry: a, type: 'RA', lastSeen: now, active: true });
		}
		else
			display.push({ entry: a, type: '', lastSeen: now, active: true });
	}

	for (key in ipv6_ra_cache) {
		cached = ipv6_ra_cache[key];
		if (!Object.prototype.hasOwnProperty.call(ipv6_ra_cache, key))
			continue;
		if (!cached || !isIPv6Neighbor(cached.entry) || cached.entry[2] == ipv6_wan_ifname ||
		    !isFinite(cached.lastSeen) ||
		    now - cached.lastSeen >= cacheTtl || leases[cached.entry[0]]) {
			delete ipv6_ra_cache[key];
			changed = true;
			continue;
		}
		if (!live[key])
			display.push({ entry: cached.entry, type: 'RA', lastSeen: cached.lastSeen, active: false });
	}

	if (ipv6_ra_cache_boot_id && (changed || now - ipv6_ra_cache_save_time >= 60000)) {
		try {
			window.localStorage.setItem(ipv6_ra_cache_key, JSON.stringify(ipv6_ra_cache));
			ipv6_ra_cache_save_time = now;
		}
		catch (ex) {
			if (window.console && console.warn)
				console.warn('status-devices: unable to save cached IPv6 neighbors', ex);
			ipv6_ra_cache_save_time = now;
		}
	}

	return display;
}

function ipv6AgeText(timestamp) {
	var seconds = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
	if (seconds < 60)
		return seconds + ' seconds';
	if (seconds < 3600)
		return Math.floor(seconds / 60) + ' minutes';
	if (seconds < 86400)
		return Math.floor(seconds / 3600) + ' hours';
	return Math.floor(seconds / 86400) + ' days';
}
/* IPV6-END */

//	<% jsdefaults(); %>
//	<% devlist(); %>
//	<% lanip(1); %>

var list = [];
var list_last = [];
var xob = null;
var cmd = null;
var wol = null;
var cmdresult = '';
var cprefix = 'status_devices';
/* DISCOVERY-BEGIN */
var discovery_clear = parseInt(cookie.get(cprefix + '_discovery_clear')) || 0;
var clear2 = (discovery_clear === 1) ? 'clear' : '';
var discovery_limit = cookie.get(cprefix+'_discovery_limit') || '60';
var discovery_target = cookie.get(cprefix+'_discovery_target') || 'lan';
var discovery_mode = cookie.get(cprefix+'_discovery_mode') || 'off';
var wait = gc_time;
var time_o;
/* DISCOVERY-END */
var show_wan_entries = cookie.get(cprefix+'_show_wan_entries') || '1';

var ref = new TomatoRefresh('update.cgi', 'exec=devlist', 5, 'status_devices_refresh');

ref.refresh = function(text) {
	try {
		var required = 'a:arplist a:wlnoise a:wldev o:nvram a:dhcpd_lease';
/* IPV6-BEGIN */
		required += ' a:ipv6_neigh a:ipv6_dhcp s:ipv6_wan_ifname s:ipv6_ra_cache_boot_id';
/* IPV6-END */
		var data = decodeData(text, required, /^gc_time$/);
		arplist = data.arplist;
		wlnoise = data.wlnoise;
		wldev = data.wldev;
		nvram = data.nvram;
		dhcpd_lease = data.dhcpd_lease;
/* IPV6-BEGIN */
		ipv6_neigh = data.ipv6_neigh;
		ipv6_dhcp = data.ipv6_dhcp;
		ipv6_wan_ifname = data.ipv6_wan_ifname;
		ipv6_ra_cache_boot_id = data.ipv6_ra_cache_boot_id;
/* IPV6-END */
/* DISCOVERY-BEGIN */
		if (typeof data.gc_time == 'number') gc_time = data.gc_time;
/* DISCOVERY-END */
	}
	catch (ex) {
		if (window.console && console.warn)
			console.warn('status-devices: unable to decode device list', ex);
		return;
	}

	dg.removeAllData();
	dg.populate();
	dg.resort();
	for (var uidx = 0; uidx < wl_ifaces.length; ++uidx) {
		if (wl_sunit(uidx) < 0 && E('noise'+uidx) != null) {
			elem.setInnerHTML(E('noise'+uidx), wlnoise[uidx]);
			setNoiseBar(uidx, wlnoise[uidx]);
		}
	}
}

/* DISCOVERY-BEGIN */
var discovery = new TomatoRefresh('update.cgi', 'exec=discovery&arg0='+discovery_mode+'&arg1='+discovery_target+'&arg2='+clear2+'&arg3='+discovery_limit, gc_time, '', 1);
discovery.refresh = function() { }
/* DISCOVERY-END */

var dg = new TomatoGrid();

dg.setup = function() {
	this.init('dev-grid', 'sort');
	this.headerSet(['Interface','Media','MAC Address','IP Address','Hostname','RSSI','Quality &nbsp;','TX/RX<br>Rate','Lease&nbsp;']);
	this.populate();
	this.sort(3);
}

dg.populate = function() {
	var i, j, k, l;
	var a, b, c, e, f, ip_display;
	var mode = '', wan_gw, found_last, is_wds = 0;

/* IPV6-BEGIN */
	var i2, e2, ipv6_entry, leaseMac, liveMac;
	ipv6_neigh_display = buildIPv6NeighborDisplay();
/* IPV6-END */

	list = [];
	wl_info = [];

	for (i = 0; i < list.length; ++i) {
		list[i].ip = '';
		list[i].ifname = '';
		list[i].ifstatus = '';
		list[i].bridge = '';
		list[i].freq = '';
		list[i].ssid = '';
		list[i].mode = '';
		list[i].unit = 0;
		list[i].name = '';
		list[i].nameHTML = 0;
		list[i].rssi = '';
		list[i].txrx = '';
		list[i].lease = '';
		list[i].lan = '';
		list[i].wan = '';
		list[i].proto = '';
		list[i].media = '';
	}

	/* [ ifname, unitstr, unit, subunit, ssid, hwaddr, up, max_no_vifs, mode(ap/wet/wds), bssid ] */
	for (i = 0; i < wl_ifaces.length; ++i) {
		a = wl_ifaces[i];
		c = wl_display_ifname(i);
		if (a[6] != 1)
			b = 'Down';
		else {
			for (j = 0; j < xifs[0].length ; ++j) {
				if ((nvram[xifs[0][j]+'_ifnames']).indexOf(a[0]) >= 0) {
					b = xifs[1][j];
					break;
				}
			}
		}
		wl_info.push([a[0], c.substr(c.indexOf('/') + 2), a[4], a[8], b, i]);
	}

	/* [ "wl0.1/eth1/2/3", "MAC", -53, 39000, 144444, 56992, (unit[0/1/2]) ] */
	for (i = wldev.length - 1; i >= 0; --i) {
		a = wldev[i];
		if (a[0].indexOf('wds') == 0)
			e = get(a[1], '-');
		else
			e = get(a[1], null);

		e.ifname = a[0];
		e.unit = a[6] * 1;
		e.rssi = a[2];
/* TOMATO64-BEGIN */
		/* the radio of the link the client is on: an MLO access point is one ifname on several bands */
		e.radio = (a.length > 7) ? a[7] * 1 : e.unit;
/* TOMATO64-END */

		for (j = wl_info.length -1 ; j >= 0; --j) {
			is_wds = (e.ip == '-' && ((nvram['wl'+wl_info[j][5]+'_mode'] == 'wds') || (nvram['wl'+wl_info[j][5]+'_mode'] == 'ap' && nvram['wl'+wl_info[j][5]+'_wds_enable'] == 1)));
/* TOMATO64-REMOVE-BEGIN */
			if ((wl_info[j][0] == e.ifname) || (is_wds)) {
/* TOMATO64-REMOVE-END */
/* TOMATO64-BEGIN */
			if (((wl_info[j][0] == e.ifname) && (wl_radio(wl_info[j][5]) == e.radio)) || (is_wds)) {
				e.uidx = wl_info[j][5];
/* TOMATO64-END */
				e.freq = wl_info[j][1];
				e.ssid = wl_info[j][2];
				e.mode = (is_wds ? 'wds' : wl_info[j][3]);
				if (!is_wds)
					e.ifstatus = wl_info[j][4];
				if (e.mode == 'wet')
					mode = e.mode;
			}
		}

		if ((a[3] >= 1000) || (a[4] >= 1000))
			e.txrx = ((a[3] >= 1000) ? Math.round(a[3] / 1000) : '-')+' / '+((a[4] >= 1000) ? Math.round(a[4] / 1000) : '-');
	}

	/* special case: pppoe/pptp/l2tp WAN */
	for (i = MAXWAN_NUM; i >= 1; --i) {
		k = (i == 1) ? '' : i.toString();
		var proto = nvram['wan'+k+'_proto'];
		if ((proto == 'pppoe' || proto == 'pptp' || proto == 'l2tp') && nvram['wan'+k+'_hwaddr']) {
			e = get(nvram['wan'+k+'_hwaddr'], null);
			e.ifname = (nvram['wan'+k+'_iface'] ? nvram['wan'+k+'_iface'] : (nvram['wan'+k+'_ifname'] ? nvram['wan'+k+'_ifname'] : 'ppp+'));
			var face = (nvram['wan'+k+'_ifname'] ? nvram['wan'+k+'_ifname'] : (nvram['wan'+k+'_ifnameX'] ? nvram['wan'+k+'_ifnameX'] : ''));
			var ip = nvram['wan'+k+'_ppp_get_ip'];
			var gw = nvram['wan'+k+'_gateway_get'];
			if ((!gw) || (gw == '0.0.0.0'))
				gw = nvram['wan'+k+'_gateway'];

			e.ip = 'r:&nbsp;'+gw+(ip && ip != '0.0.0.0' ? '<br>l:&nbsp;'+ip : '');
			var ip2 = nvram['wan'+k+'_ipaddr'];
			var gw2 = nvram['wan'+k+'_gateway'];
			if (nvram['wan'+k+'_pptp_dhcp'] == '1') {
				if (gw2 && gw2 != '0.0.0.0' && gw2 != gw && ip2 && ip2 != '0.0.0.0' && ip2 != ip) {
					e.ip = 'r:&nbsp;'+gw+'<br>l:&nbsp;'+ip;
					e.name = 'r:&nbsp;'+escapeHTML(''+gw2)+(face ? '&nbsp;<small>('+escapeHTML(''+face)+')<\/small>' : '')+'<br>l:&nbsp;'+escapeHTML(''+ip2)+(face ? '&nbsp;<small>('+escapeHTML(''+face)+')<\/small>' : '');
					e.nameHTML = 1;
				}
			}
			else {
				if (proto == 'pptp') /* is this correct? feedback needed */
					e.ip = 'r:&nbsp;'+nvram['wan'+k+'_pptp_server_ip']+'<br>l:&nbsp;'+ip;
			}
		}
	}

	/* [ "name", "IP", "MAC", "0 days, 23:46:28" ] */
	for (i = dhcpd_lease.length - 1; i >= 0; --i) {
		a = dhcpd_lease[i];
		e = get(a[2], a[1]);
		b = a[3].indexOf(',') + 1;
		c = a[3].slice(0, b)+'<br>'+a[3].slice(b);
		e.lease = '<small><a href="javascript:deleteLease(\'L'+i+'\',\''+a[1]+'\',\''+a[2]+'\',\''+e.ifname+'\')" title="Delete Lease'+(e.ifname ? ' and Deauth' : '')+'" id="L'+i+'">'+c+'<\/a><\/small>';
		e.name = a[0];
		e.leaseSeconds = parseLeaseTime(a[3]);
	}

/* IPV6-BEGIN */
	/* IPv6 step 1/2 - catch wireless devices: sync IPv4/IPv6 Infos with matching mac addr (extra line/entry for IPv6 with mac, ipv6, name and lease and synced infos) */
	for (i = list.length - 1; i >= 0; --i) {
		e = list[i];
		for (i2 = list.length - 1; i2 >= 0; --i2) {
			e2 = list[i2];
			if ((e.mac != mac_null) && (e.mac == e2.mac) && (e.ip != e2.ip) && (e.mode != 'wds') && (e2.mode != 'wds')) { /* match mac, and do not touch wds device */

				/* sync infos but check first */
				if ((e.mode != '') && (e2.mode == ''))
					e2.mode = e.mode;
				else if ((e2.mode != '') && (e.mode == ''))
					e.mode = e2.mode;

				if ((e.ifname != '') && (e2.ifname == ''))
					e2.ifname = e.ifname;
				else if ((e2.ifname != '') && (e.ifname == ''))
					e.ifname = e2.ifname;

				if ((e.ifstatus != '') && (e2.ifstatus == ''))
					e2.ifstatus = e.ifstatus;
				else if ((e2.ifstatus != '') && (e.ifstatus == ''))
					e.ifstatus = e2.ifstatus;

				if ((e.unit != '') && (e2.unit == ''))
					e2.unit = e.unit;
				else if ((e2.unit != '') && (e.unit == ''))
					e.unit = e2.unit;

				if ((e.name != '') && (e2.name == '')) {
					e2.name = e.name;
					e2.nameHTML = e.nameHTML;
				}
				else if ((e2.name != '') && (e.name == '')) {
					e.name = e2.name;
					e.nameHTML = e2.nameHTML;
				}

				if ((e.freq != '') && (e2.freq == ''))
					e2.freq = e.freq;
				else if ((e2.freq != '') && (e.freq == ''))
					e.freq = e2.freq;

				if ((e.ssid != '') && (e2.ssid == ''))
					e2.ssid = e.ssid;
				else if ((e2.ssid != '') && (e.ssid == ''))
					e.ssid = e2.ssid;

				if ((e.rssi != '') && (e2.rssi == ''))
					e2.rssi = e.rssi;
				else if ((e2.rssi != '') && (e.rssi == ''))
					e.rssi = e2.rssi;

				if ((e.txrx != '') && (e2.txrx == ''))
					e2.txrx = e.txrx;
				else if ((e2.txrx != '') && (e.txrx == ''))
					e.txrx = e2.txrx;
			}
		}
	}
/* IPV6-END */

	/* [ "IPv4", "MAC", "interface", "name" ] */
	for (i = arplist.length - 1; i >= 0; --i) {
		a = arplist[i];
		if ((e = get(a[1], a[0])) != null) {
			if (e.ifname == '')
				e.ifname = a[2];

			e.bridge = a[2];
			if (e.name == '')
				e.name = a[3];
		}
	}

/* IPV6-BEGIN */
	/* [ "IPv6", "MAC", "hostname", "lease", "MAC status" ] */
	for (i = ipv6_dhcp.length - 1; i >= 0; --i) {
		a = ipv6_dhcp[i];
		if (!Array.isArray(a) || a.length < 4 || !isIPv6Address(a[0]))
			continue;
		leaseMac = a[1] || mac_null;
		liveMac = '';
		for (j = 0; j < ipv6_neigh_display.length; ++j) {
			ipv6_entry = ipv6_neigh_display[j];
			if (!ipv6_entry.active || ipv6_entry.type != 'DHCP' || ipv6_entry.entry[0] != a[0])
				continue;
			if (liveMac && liveMac != ipv6_entry.entry[1]) {
				liveMac = '';
				break;
			}
			liveMac = ipv6_entry.entry[1];
		}
		e = get(liveMac || leaseMac, a[0]);
		e.ipv6Type = 'DHCP';
		e.macObserved = (!liveMac && a[4] == 'observed' && e.mac != mac_null);
		if (e.name == '')
			e.name = a[2];
		if (a[3] != '') {
			e.lease = '<small>'+escapeHTML(''+a[3])+'<\/small>';
			e.leaseSeconds = parseLeaseTime(a[3]);
		}
	}

	for (i = ipv6_neigh_display.length - 1; i >= 0; --i) {
		ipv6_entry = ipv6_neigh_display[i];
		a = ipv6_entry.entry;
		if ((e = get(a[1], a[0])) != null) {
			if (e.ifname == '')
				e.ifname = a[2];

			e.bridge = a[2];
			if (e.name == '')
				e.name = a[3];
			if (ipv6_entry.type != '')
				e.ipv6Type = ipv6_entry.type;
			if (ipv6_entry.type == 'DHCP' && ipv6_entry.active)
				e.macObserved = false;
			if (!ipv6_entry.active && ipv6_entry.lastSeen != null && e.lease == '')
				e.lease = '<small>Last seen '+escapeHTML(ipv6AgeText(ipv6_entry.lastSeen))+' ago<\/small>';
		}
	}
/* IPV6-END */

	/* [ "MAC", "IP", "name", "BoundTo" ] */
	var dhcpd_static = nvram.dhcpd_static.split('>');
	for (i = dhcpd_static.length - 1; i >= 0; --i) {
		a = dhcpd_static[i].split('<');
		if (a.length < 4)
			continue;

		/* find and compare max 2 MAC(s) */
		c = a[0].split(',');

		loop1:
		for (j = c.length - 1; j >= 0; --j) {
			if ((e = find(c[j], a[1])) == null) {
				/* special case for gateway */
				for (l = 1; l <= MAXWAN_NUM; l++) {
					k = (l == 1) ? '' : l.toString();
					wan_gw = nvram['wan'+k+'_gateway'];
					if (wan_gw != '' && wan_gw != '0.0.0.0' && (e = find(c[j], null)) != null && e.ip != '' && lanip.indexOf(e.ip.substr(0, e.ip.lastIndexOf('.'))) == -1) {
						e.ip = nvram['wan'+k+'_gateway'];
						break loop1;
					}
				}
			}
			else
				break;
		}
		if (j < 0)
			continue;

		if (e.ip == '')
			e.ip = a[1];

		/* empty name - add */
		if (e.name == '')
			e.name = a[2];
		/* not empty: compare name from dhcpd_lease and dhcpd_static, if different - add */
		else {
			b = e.name.toLowerCase();
			c = a[2].toLowerCase();
			if ((b.indexOf(c) == -1) && (c.indexOf(b) == -1))
				e.name += ', '+a[2];
		}
	}

	/* step 1: prepare list */
	for (i = list.length - 1; i >= 0; --i) {
		e = list[i];

/* TOMATO64-REMOVE-BEGIN */
		var ifidx = wl_uidx(e.unit);
/* TOMATO64-REMOVE-END */
/* TOMATO64-BEGIN */
		/* the noise of the band the client is on, not the first band of its unit */
		var ifidx = (e.uidx !== undefined) ? e.uidx : wl_uidx(e.unit);
/* TOMATO64-END */
		if ((e.rssi !== '') && (ifidx >= 0) && (wlnoise[ifidx] < 0)) {
			if (e.rssi >= -50)
				e.qual = 100;
			else if (e.rssi >= -80) /* between -50 ~ -80dbm */
				e.qual = Math.round(24 + ((e.rssi + 80) * 26)/10);
			else if (e.rssi >= -90) /* between -80 ~ -90dbm */
				e.qual = Math.round(24 + ((e.rssi + 90) * 26)/10);
			else
				e.qual = 0;
		}
		else
			e.qual = -1;

		/* fix problem with arplist */
		if (e.bridge == '' && e.mode != 'wds') {
			for (j = 0; j <= MAX_BRIDGE_ID; j++) {
				k = (j == 0) ? '' : j.toString();
				if (nvram['lan'+k+'_ipaddr'] && (nvram['lan'+k+'_ipaddr'].substr(0, nvram['lan'+k+'_ipaddr'].lastIndexOf('.'))) == (e.ip.substr(0, e.ip.lastIndexOf('.')))) {
					e.bridge = 'br'+j;
					break;
				}
			}
		}

		/* find LANx */
		for (j = 0; j <= MAX_BRIDGE_ID; j++) {
			k = (j == 0) ? '' : j.toString();
			if (nvram['lan'+k+'_ifname'] == e.bridge && e.bridge != '') {
				e.lan = 'LAN'+j+' ';
				break;
			}
		}

		/* find WANx, proto */
		for (j = 1; j <= MAXWAN_NUM; j++) {
			k = (j == 1) ? '' : j.toString();
			if (((nvram['wan'+k+'_ifname'] == e.ifname) || (nvram['wan'+k+'_ifnameX'] == e.ifname) || (nvram['wan'+k+'_iface'] == e.ifname)) && e.ifname != '' && nvram['wan'+k+'_hwaddr'] != '') {
				e.wan = 'WAN'+(j ? (j - 1) : '0')+' ';
				e.proto = nvram['wan'+k+'_proto'];
				break;
			}
		}
/* IPV6-BEGIN */
		if (ipv6_wan_ifname && e.ifname == ipv6_wan_ifname && isIPv6Address(e.ip)) {
			e.wan = 'WAN0 ';
			e.proto = nvram.wan_proto;
		}
/* IPV6-END */
	}

/* IPV6-BEGIN */
	/* step 2: IPv6 step 2/2 - catch wired devices: sync IPv4/IPv6 Infos with matching mac addr */
	for (i = list.length - 1; i >= 0; --i) {
		e = list[i];
		for (i2 = list.length - 1; i2 >= 0; --i2) {
			e2 = list[i2];
			if ((e.mac != mac_null) && (e.mac == e2.mac) && (e.ip != e2.ip) && (e.mode != 'wds') && (e2.mode != 'wds')) { /* match mac, and do not touch wds device */

				/* sync infos but check first */
				if ((e.ifname != '') && (e2.ifname == ''))
					e2.ifname = e.ifname;
				else if ((e2.ifname != '') && (e.ifname == ''))
					e.ifname = e2.ifname;

				if ((e.name != '') && (e2.name == '')) {
					e2.name = e.name;
					e2.nameHTML = e.nameHTML;
				}
				else if ((e2.name != '') && (e.name == '')) {
					e.name = e2.name;
					e.nameHTML = e2.nameHTML;
				}

				if ((e.bridge != '') && (e2.bridge == ''))
					e2.bridge = e.bridge;
				else if ((e2.bridge != '') && (e.bridge == ''))
					e.bridge = e2.bridge;

				if ((e.lan != '') && (e2.lan == ''))
					e2.lan = e.lan;
				else if ((e2.lan != '') && (e.lan == ''))
					e.lan = e2.lan;
			}
		}
	}
/* IPV6-END */

	/* step 3: finish it */
	for (i = list.length - 1; i >= 0; --i) {
		e = list[i];

		if ((e.mac != mac_null) && (e.mac.match(/^([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})/)) && e.proto != 'pppoe' && e.proto != 'pptp' && e.proto != 'l2tp') {
			b = e.mac;
/* OUI-BEGIN */
			b = '<a href="javascript:searchOUI(\''+RegExp.$1+'-'+RegExp.$2+'-'+RegExp.$3+'\','+i+')" title="OUI Search">'+e.mac+'<\/a><div style="display:none" id="gW_'+i+'">&nbsp; <img src="spin.svg" alt="" style="vertical-align:middle"><\/div>';
/* OUI-END */
			if (e.macObserved)
				b += '<br><small>Last observed<\/small>';
			b += '<br><small class="pics">'+
			    '<a href="javascript:addStatic('+i+')" title="DHCP Reservation">[DR]<\/a> '+
			    '<a href="javascript:addbwlimit('+i+')" title="BW Limiter">[BWL]<\/a> '+
			    '<a href="javascript:addRestrict('+i+')" title="Access Restriction">[AR]<\/a>';

/* TOMATO64-REMOVE-BEGIN */
			if (e.rssi != '')
/* TOMATO64-REMOVE-END */
/* TOMATO64-BEGIN */
			/* not for the router's own uplink: the far end is an AP or a mesh peer, not one of our clients */
			if (e.rssi != '' && e.mode != 'wet' && e.mode != 'sta' && e.mode != 'psta' && e.mode != 'mesh')
/* TOMATO64-END */
				b += ' <a href="javascript:addWF('+i+')" title="Wireless Filter">[WLF]<\/a>';

			b += '<\/small>';
		}
		else
			b = '&nbsp;<br>&nbsp;';

		if (e.ssid != '')
			c = '<br><small>'+escapeHTML(''+e.ssid)+'<\/small>';
		else {
			if (e.proto == 'dhcp')
				a = 'DHCP'
			else if (e.proto == 'pppoe')
				a = 'PPPoE'
			else if (e.proto == 'static')
				a = 'Static'
			else if (e.proto == 'pptp')
				a = 'PPTP'
			else if (e.proto == 'l2tp')
				a = 'L2TP'
			else
				a = '';

			c = (a ? '<br><small>'+a+'<\/small>' : '');
		}

		/* fix issue when disconnected WL devices are displayed (for a while) as a LAN devices */
		found_last = 0;
		for (j = list_last.length - 1; j >= 0; --j) {
			if (e.mac == list_last[j][0] && e.ip == list_last[j][1]) {
				found_last = 1;
				break;
			}
		}
		if (found_last == 0 && e.freq != '') /* WL, new */
			list_last.push([e.mac, e.ip]);

		a = '';
		if (e.freq != '') /* WL */
/* BCM53XX-BEGIN */
			a = e.ifstatus+' '+(e.ifname.indexOf('.') == -1 ? e.ifname+' (wl'+e.unit+')' : '('+e.ifname+')')+c;
/* BCM53XX-END */
/* BCM53XX-NO-BEGIN */
			a = e.lan+e.wan+'('+e.ifname+')'+c;
/* BCM53XX-NO-END */
		else if (e.ifname != '' && found_last == 0)
			a = e.lan+e.wan+'('+e.ifname+')'+c;
		else
			e.rssi = 1; /* fake value only for checking */

		f = '';
		if (e.freq != '') {
			f = '<span class="wl'+(e.freq == '5 GHz' ? '50' : '24')+'svg" '+((e.mode == 'wet' || e.mode == 'sta' || e.mode == 'psta' || (e.mode == 'wds' && e.proto == 'disabled')) ? 'style="filter:invert(1)"' : '')+' title="'+e.freq+'">&nbsp;<\/span>';
			e.media = (e.freq == '5 GHz' ? 1 : 2);
/* TOMATO64-BEGIN */
			if (e.freq == '6 GHz') {
				f = '<span class="wl60svg" '+((e.mode == 'wet' || e.mode == 'sta' || e.mode == 'psta' || e.mode == 'mesh' || (e.mode == 'wds' && e.proto == 'disabled')) ? 'style="filter:invert(1)"' : '')+' title="'+e.freq+'">&nbsp;<\/span>';
				e.media = 0;
			}
			else if (e.mode == 'mesh') /* a mesh peer is an uplink too, draw it like the upstream AP of a client */
				f = '<span class="wl'+(e.freq == '5 GHz' ? '50' : '24')+'svg" style="filter:invert(1)" title="'+e.freq+'">&nbsp;<\/span>';
/* TOMATO64-END */
		}
		else if (e.ifname != '' && mode != 'wet') {
			c = (e.wan != '' ? 'style="filter:invert(1)"' : '');
/* USB-BEGIN */
			if ((e.proto == 'lte') || (e.proto == 'ppp3g')) {
				f = '<span class="cellsvg"'+c+' title="LTE / 3G">&nbsp;<\/span>';
				e.media = 3;
			}
			else
/* USB-END */
			     if (e.rssi != 1) {
				f = '<span class="ethsvg"'+c+' title="Ethernet">&nbsp;<\/span>';
				e.media = 4;
			}
		}
		if (e.rssi == 1) {
			if (e.mac != mac_null && e.mac.match(/^([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})/))
				f = '<a href="javascript:wake('+i+')" class="status_devices"><span class="dissvg"'+c+' title="Click to wake up">&nbsp;<\/span><\/a>';
			else
				f = '<span class="dissvg"'+c+' title="Disconnected">&nbsp;<\/span>';

			e.media = 5;
		}

		if (e.macObserved) {
			a = '';
			f = '<span title="MAC last observed; connection state unknown">?<\/span>';
			e.media = 5;
			e.rssi = '';
			e.qual = -1;
			e.txrx = '';
		}

		var showWanEntriesNum = Number(show_wan_entries);
		var isWan = a.includes("WAN");
		if (
			(showWanEntriesNum === 0 && !isWan) ||	/* 0 (Disabled): Show if not a WAN */
			showWanEntriesNum === 1 ||		/* 1 (Show ALL WANs/non-WANs): Always show */
			(showWanEntriesNum === 2 && isWan)	/* 2 (Show ONLY WANs): Show if it IS a WAN */
		) {
			ip_display = e.ipv6Type ? '<small>'+e.ipv6Type+':<\/small> '+escapeHTML(''+e.ip) : e.ip;
			this.insert(-1, e, [ a,
			                     '<div id="media_'+i+'">'+f+'<\/div>',
			                     b,
			                     (e.mode === 'wds' ? '' : ip_display),
			                     (e.nameHTML ? e.name : escapeHTML(''+e.name)),
			                     (e.rssi < 0 ? e.rssi+' <small>dBm<\/small>' : ''),
			                     (e.qual < 0 ? '' : '<small>'+e.qual+'<\/small> <img src="bar'+Math.min(Math.max(Math.floor(e.qual / 12), 1), 6)+'.gif" id="bar_'+i+'" alt="">'),
			                     e.txrx,
			                     e.lease
			], false);
		}
	}
}

dg.sortCompare = function(a, b) {
	var col = this.sortColumn;
	var ra = a.getRowData();
	var rb = b.getRowData();
	var r, va, vb;

	switch (col) {
	case 1: /* media */
		r = cmpInt(ra.media, rb.media);
	break;
	case 3: /* IP address */
		r = cmpIP(ra.ip, rb.ip);
	break;
	case 5: /* RSSI */
		r = cmpInt(ra.rssi, rb.rssi);
	break;
	case 6: /* quality */
		r = cmpInt(ra.qual, rb.qual);
	break;
	case 8: /* lease */
		va = (ra.leaseSeconds !== undefined) ? ra.leaseSeconds : Infinity;
		vb = (rb.leaseSeconds !== undefined) ? rb.leaseSeconds : Infinity;

		if (va === vb) r = 0;
		else if (va === Infinity) r = 1;
		else if (vb === Infinity) r = -1;
		else r = cmpInt(va, vb);
	break;
	default:
		r = cmpText(a.cells[col].innerHTML, b.cells[col].innerHTML);
	}

	if (r == 0) {
		r = cmpIP(ra.ip, rb.ip);
		if (r == 0)
			r = cmpText(ra.ifname, rb.ifname);
	}

	return this.sortAscending ? r : -r;
}

function parseLeaseTime(str) {
	var days, hours, mins, secs;
	var seconds = 0;

	if (!str || str.trim() === '' || str.match(/infinite/i)) return Infinity;

	days = str.match(/(\d+)\s*d/i);
	if (days) seconds += parseInt(days[1], 10) * 86400;

	hours = str.match(/(\d+)\s*h/i);
	if (hours) seconds += parseInt(hours[1], 10) * 3600;

	mins = str.match(/(\d+)\s*m/i);
	if (mins) seconds += parseInt(mins[1], 10) * 60;

	secs = str.match(/(\d+)\s*s/i);
	if (secs) seconds += parseInt(secs[1], 10);

	return seconds > 0 ? seconds : Infinity;
}

function find(mac, ip) {
	var e, i;

	mac = mac.toUpperCase();
	for (i = list.length - 1; i >= 0; --i) {
		e = list[i];
		if (((e.mac == mac) && ((e.ip == ip) || (e.ip == '') || (ip == null))) || ((e.mac == mac_null) && (e.ip == ip)))
			return e;
	}

	return null;
}

function get(mac, ip) {
	var e;

	mac = mac.toUpperCase();
	if ((e = find(mac, ip)) != null) {
		if (e.mac == mac_null && mac != mac_null)
			e.mac = mac;
		if (ip)
			e.ip = ip;

		return e;
	}

	e = {
		mac: mac,
		ip: ip || '',
		ifname: '',
		ifstatus: '',
		bridge: '',
		freq: '',
		ssid: '',
		mode: '',
		unit: 0,
		name: '',
		nameHTML: 0,
		rssi: '',
		txrx: '',
		lease: '',
		lan: '',
		wan: '',
		proto: '',
		media: '',
		macObserved: false
	};
	list.push(e);

	return e;
}

function _deleteLease(ip, mac, wl) {
	form.submitHidden('dhcpd.cgi', { remove: ip, mac: mac, wl: wl });
}

function deleteLease(a, ip, mac, wl) {
	if (!confirm("Delete lease?"))
		return;

	if (xob)
		return;

	if ((xob = new XmlHttp()) == null) {
		_deleteLease(ip, mac, wl);
		return;
	}

	a = E(a);
	elem.setInnerHTML(a, 'deleting...');

	xob.onCompleted = function(text, xml) {
		elem.setInnerHTML(a, '...');
		xob = null;
	}
	xob.onError = function() {
		_deleteLease(ip, mac, wl);
	}

	xob.post('dhcpd.cgi', 'remove='+ip+'&mac='+mac+'&wl='+wl);
}

function wake(n) {
	var e = list[n];

	if (!confirm('Wake up this device ('+(e.name ? e.name : e.mac)+')?'))
		return;

	if (wol)
		return;

	wol = new XmlHttp();

	wol.onCompleted = function(text, xml) {
		wol = null;
	}

	wol.onError = function() {
		wol = null;
	}

	wol.post('wakeup.cgi', 'mac='+e.mac);
}

function addStatic(n) {
	var e = list[n];
	cookie.set('addstatic', [e.mac, e.ip, e.name.split(',')[0]].join(','), 1);
	location.href = 'basic-static.asp';
}

function addWF(n) {
	var e = list[n];
	cookie.set('addmac', [e.mac, e.name.split(',')[0]].join(','), 1);
/* BCM53XX-BEGIN */
	location.href = 'basic-wfilter.asp';
/* BCM53XX-END */
/* BCM53XX-NO-BEGIN */
	location.href = 'basic-wireless.asp';
/* BCM53XX-NO-END */
}

function addbwlimit(n) {
	var e = list[n];
	cookie.set('addbwlimit', [e.ip, e.name.split(',')[0]].join(','), 1);
	location.href = 'bwlimit.asp';
}

function addRestrict(n) {
	var e = list[n];
	cookie.set('addrestrict', [e.mac, e.name.split(',')[0]].join(','), 1);
	form.submitHidden('tomato.cgi', { _redirect: 'restrict-edit.asp', rruleN: -1 });
}

function onRefToggle() {
	ref.toggle();

/* DISCOVERY-BEGIN */
	if (!ref.running) {
		if (discovery.running)
			discovery.stop();
	}
	else
		discovery.toggle();
/* DISCOVERY-END */
}

/* DISCOVERY-BEGIN */
function tick() {
	var clock = E('wait');
	var spin = E('spin');

	if (ref.running && discovery_mode !== 'off' && E('refresh-button').value == 'Stop' && E('refresh-time').value != 0) {
		elem.setInnerHTML(clock, wait+' sec');
		clock.style.display = 'inline-block';
		spin.style.display = 'inline';

		if (wait <= 0) {
			discovery.initPage(0, gc_time);
			wait = gc_time;
		}
		else {
			wait--;
		}
		time_o = setTimeout(tick, 1000);
	}
	else {
		clock.style.display = 'none';
		spin.style.display = 'none';
		wait = gc_time;
		clearTimeout(time_o);
	}
}

function verifyFields(f, c) {
	if (discovery.running) discovery.stop();
	discovery_clear = E('_discovery_clear').checked ? 1 : 0;
	cookie.set(cprefix+'_discovery_clear', discovery_clear);
	clear2 = (discovery_clear === 1) ? 'clear' : '';
	discovery_limit = E('_discovery_limit').value;
	cookie.set(cprefix+'_discovery_limit', discovery_limit);
	discovery_target = E('_discovery_target').value;
	cookie.set(cprefix+'_discovery_target', discovery_target);
	discovery_mode = E('_discovery_mode').value;
	cookie.set(cprefix+'_discovery_mode', discovery_mode);
	show_wan_entries = E('_show_wan_entries').value;
	cookie.set(cprefix+'_show_wan_entries', show_wan_entries);
	discovery = new TomatoRefresh('update.cgi', 'exec=discovery&arg0='+discovery_mode+'&arg1='+discovery_target+'&arg2='+clear2+'&arg3='+discovery_limit, gc_time, '', 1);
	discovery.refresh = function() { }

	if (ref.running)
		discovery.initPage(0, gc_time);

	if (discovery_mode !== 'off') {
		wait = gc_time;
		clearTimeout(time_o);
		tick();
	}

	return true;
}
/* DISCOVERY-END */

function setNoiseBar(i, lvl) {
	var num;

	if (lvl >= -69)
		num = 1;
	else if (lvl >= -75)
		num = 2;
	else if (lvl >= -81)
		num = 3;
	else if (lvl >= -87)
		num = 4;
	else if (lvl >= -93)
		num = 5;
	else
		num = 6;

	elem.setInnerHTML(E('noiseimg_'+i), '<img src="bar'+num+'.gif" id="barnoise_'+i+'" alt="">');
}

function earlyInit() {
	for (var uidx = 0; uidx < wl_ifaces.length; ++uidx) {
		if (wl_sunit(uidx) < 0 && E('noise'+uidx) != null) {
			setNoiseBar(uidx, wlnoise[uidx]);
		}
	}
	dg.setup();
/* DISCOVERY-BEGIN */
	E('_discovery_clear').checked = (discovery_clear === 1);
	addEvent(document, 'DOMContentLoaded', function() {
		var sel = E('_show_wan_entries');
		sel && addEvent(sel, 'change', function() {
			ref.initPage(0, 3);
		});
	});
/* DISCOVERY-END */
	insOvl();
}

function init() {
	restoreVisibility(cprefix, 'notes');
	dg.recolor();

	ref.initPage(3000, 3);
/* DISCOVERY-BEGIN */
	if (ref.running) {
		discovery.initPage(0, gc_time);
		tick();
	}

	addEvent(E('refresh-button'), 'click', tick);
/* DISCOVERY-END */
}
</script>
</head>

<body onload="init()">
<table id="container">
<tr><td colspan="2" id="header">
	<div class="title"><a href="/">Tomato64</a></div>
	<div class="version">Version <% version(); %> on <% nv("t_model_name"); %><span class="blinking bl2"><script><% anonupdate(); %> anon_update()</script>&nbsp;</span></div>
</td></tr>
<tr id="body"><td id="navi"><script>navi()</script></td>
<td id="content">
<div id="ident"><% ident(); %> | <script>wikiLink();</script></div>

<!-- / / / -->

<div class="section-title">Device List</div>
<div class="section">
	<div class="tomato-grid" id="dev-grid"></div>

	<script>
		var f = [];
		for (var uidx = 0; uidx < wl_ifaces.length; ++uidx) {
			var u = wl_unit(uidx);
/* BCM53XX-BEGIN */
			if (nvram['wl'+u+'_radio'] == 1 && wl_sunit(uidx) < 0)
/* BCM53XX-END */
/* BCM53XX-NO-BEGIN */
			if (wl_sunit(uidx) < 0)
/* BCM53XX-NO-END */
					f.push( { title: '<span id="nf'+u+'" title="Noise Floor"><b>Noise<\/b> '+wl_display_ifname(uidx)+'&nbsp;<b>:<\/b><\/span>', prefix: '<span id="noiseimg_'+uidx+'"><\/span>&nbsp;<span id="noise'+uidx+'">', custom: wlnoise[uidx], suffix: '<\/span>&nbsp;<small>dBm<\/small>' } );
		}
		createFieldTable('', f);
	</script>
</div>
<!-- DISCOVERY-BEGIN -->
<div class="section-title">Network Discovery</div>
<div class="section">
	<script>
		createFieldTable('', [
			{ title: 'Sanitize results', name: 'discovery_clear', type: 'checkbox', value: 'clear', checked: (discovery_clear === 1) ? 'checked' : '' },
			{ title: 'Max Probes', name: 'discovery_limit', type: 'text', maxlen: 3, size: 3, value: discovery_limit,  placeholder: '60', suffix: '<\/span>&nbsp;<small> 5 - 200<\/small>' },
			{ title: 'Scan Target', name: 'discovery_target', type: 'select', options: [['lan','LANs *'],['wan','WANs'],['both','LANs & WANs']], value: discovery_target },
			{ title: 'Scan Mode', name: 'discovery_mode', type: 'select', options: [['off','Off *'],['arping','arping (preferred)'],['traceroute','traceroute'],['nc','netcat'],['all','all (round-robin)']], suffix: '&nbsp; <img src="spin.svg" alt="" id="spin"><div id="wait"><\/div>', value: discovery_mode },
			{ title: 'Display Mode', name: 'show_wan_entries', type: 'select', options: [['1','LANs & WANs'],['0','LANs'],['2','WANs']], value: show_wan_entries }
		]);
	</script>
</div>
<!-- DISCOVERY-END -->

<!-- / / / -->

<script>writeToggleSectionTitle('Notes', 'notes');</script>
<div class="section" id="sesdiv_notes" style="display:none">
<b>Device List</b>
<ul>
	<li>You can hover over the fields in device list to find shortcuts to pre-populated pages: [DR] DHCP Reservation, [BWL] BandWidth Limiter, [AR] Access Restriction and [WLF] WireLess Filter.</li>
	<li>Clicking on the MAC address will lookup the manufacturer by looking at the first half of the MAC address, this is purely informational.</li>
	<li>When present, pressing an ON/OFF icon will send a Wake-up On Line datagram to the device, if the device supports that it will become active.</li>
	<li>Clicking on the remaining lease time lets you terminate that lease, and if it is wireless connected it will also de-authenticate it. Use with care.</li>
<!-- TOMATO64-BEGIN -->
	<li>A wireless icon drawn inverted marks a device the router itself is connected to: the upstream access point of a Client or Wireless Ethernet Bridge interface, or a peer of an 802.11s Mesh Point.</li>
<!-- IPV6-BEGIN -->
	<li>For DHCPv6 leases, "Last observed" identifies a previously seen MAC address; it does not mean the device is currently connected.</li>
<!-- IPV6-END -->
<!-- TOMATO64-END -->
</ul>
<!-- DISCOVERY-BEGIN -->
<b>Network Discovery</b>
<ul>
	<li><b>Sanitize results:</b> Before and after discovery has run, the reported state of devices known to T64 may not have settled completely, but eventually it will by itself. Ticking "Sanitize results" will speed up that process after the scan has run.</li>
	<li><b>Max Probes:</b> determines the maximum concurrent number of probes. Each eligible IP address is probed, not limiting the simultaneous probes may be too large a load for the router and negatively affect its core job: routing traffic.Range is from 5 to 200 simultaneous probes, default 60, which is the optimum on the most popular routers at the moment. That's why it is not an good idea to leave the discovery running with the web page open.</li>
	<li><b>Scan Target:</b> You can scan LANs ( default ), WANs or both, but not individual LANs or individual WANs if you have multiple. The maximum size of a subnet to scan is /22, being 1022 individual IP addresses. There is no need to do a WAN scan if the T64 router and an upstream device are the only two devices in that WAN.</li>
	<li><b>Scan Mode:</b> selects the method to obtain the status of a device on the network. the choices are:
		<ul>
		<li>Off - This is the default. No scanning is done at all. The device list is populated only by devices which have frequent contact with the router themselves. WAN devices other than the upstream router will often go undetected.</li>
		<li>arping - the most lightweight and preferred method</li>
		<li>traceroute - alternative might work better with certain devices (e.g. old Apple kit)</li>
		<li>nc - netcat is a well known alternative for scanning</li>
		<li>all - Each consecutive discovery scan is done round robin with the next discovery method</li>
	</li></ul>
	<li>When enabled the discovery runs once in 60 or 120 seconds (depending on the device) when on the right side the screen refresh is activated. As the discovery itself runs for a number of seconds - depending on your choices, network and router this may be between 10 and 30 seconds, or even more - be prepared that it may take some time before the results that appear have settled. When "One off" is chosen, please refresh the screen by ctrl-F5 instead of pressing "Refresh" again.</li>
	<li><b>Show WAN Entries:</b> Toggle to show or hide WAN devices in the device list</li>
</ul>
<!-- DISCOVERY-END -->
</div>

<!-- / / / -->

<div id="footer">
	<script>genStdRefresh(1,0,'onRefToggle()');</script>
</div>

</td></tr>
</table>
<script>earlyInit();</script>
</body>
</html>
