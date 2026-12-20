/*
 *
 * Tomato Firmware
 * Copyright (C) 2006-2009 Jonathan Zarate
 *
 * Fixes/updates (C) 2018 - 2026 pedro
 * https://freshtomato.org/
 *
 */


#include "tomato.h"
#ifdef TOMATO64
#include "wlhelper.h"
#endif /* TOMATO64 */

#include <ctype.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <string.h>
#include <netdb.h>

#include <wlutils.h>

#define MAX_CLIENTS_COUNT	128


const char lease_file[] = "/var/tmp/dhcp/leases";
const char lease_file_tmp[] = "/var/tmp/dhcp/leases.!";

static char *strupr(char *str)
{
	size_t i;
	size_t len = strlen(str);

	for (i = 0; i < len; i++)
		str[i] = toupper((unsigned char)str[i]);

	return str;
}

void asp_arplist(int argc, char **argv)
{
	FILE *f;
	char s[512], ip[16], mac[18], dev[17];
	char host[NI_MAXHOST];
	char comma;
	char *c, *js_dev, *js_host;
	unsigned int flags;

	/*
	 * cat /proc/net/arp
	 * IP address       HW type     Flags       HW address            Mask     Device
	 * 192.168.0.1      0x1         0x2         00:01:02:03:04:05     *        vlan1
	 */

	web_puts("\narplist = [");
	comma = ' ';
	if ((f = fopen("/proc/net/arp", "r"))) {
		while (fgets(s, sizeof(s), f)) {
			if (sscanf(s, "%15s %*s 0x%X %17s %*s %16s", ip, &flags, mac, dev) != 4)
				continue;

			if ((strlen(mac) != 17) || (strcmp(mac, "00:00:00:00:00:00") == 0))
				continue;

			if (flags == 0)
				continue;

			if ((resolve_addr(ip, host) != 0) || (strcmp(ip, host) == 0))
				memset(host, 0, sizeof(host));

			if ((c = strchr(host, '.')) != NULL)
				*c = 0;

			strupr(mac);
			js_dev = js_string(dev);
			js_host = js_string(host);
			web_printf("%c['%s','%s','%s','%s']", comma, ip, mac, js_dev ? js_dev : "", js_host ? js_host : "");
			free(js_dev);
			free(js_host);
			comma = ',';
		}
		fclose(f);
	}
	web_puts("];\n");
}

#ifdef TCONFIG_IPV6
static void asp_ipv6_neigh(void)
{
	FILE *f, *boot_file;
	char s[256], ip[INET6_ADDRSTRLEN], ip_normalized[INET6_ADDRSTRLEN];
	char boot_id[64];
	char mac[18], dev[IFNAMSIZ], host[NI_MAXHOST];
	char comma = ' ';
	char *c, *js_boot_id, *js_dev, *js_host, *js_wan6face;
	const char *wan6face;
	struct in6_addr addr;
	unsigned int i;
	int valid_mac, status;

	web_puts("\nipv6_ra_cache_boot_id = '");
	if ((boot_file = fopen("/proc/sys/kernel/random/boot_id", "r")) != NULL) {
		if (fgets(boot_id, sizeof(boot_id), boot_file)) {
			boot_id[strcspn(boot_id, "\r\n")] = '\0';
			js_boot_id = js_string(boot_id);
			if (js_boot_id) {
				web_puts(js_boot_id);
				free(js_boot_id);
			}
			else
				syslog(LOG_ERR, "status-devices: failed to encode router boot ID");
		}
		else
			syslog(LOG_ERR, "status-devices: failed to read router boot ID");
		fclose(boot_file);
	}
	else
		syslog(LOG_ERR, "status-devices: failed to open router boot ID");
	web_puts("';\n");

	wan6face = ipv6_enabled() ? get_wan6face() : "";
	js_wan6face = js_string(wan6face ? wan6face : "");
	web_printf("\nipv6_wan_ifname = '%s';\n", js_wan6face ? js_wan6face : "");
	if (!js_wan6face)
		syslog(LOG_ERR, "status-devices: failed to encode IPv6 WAN interface");
	free(js_wan6face);

	web_puts("\nipv6_neigh = [");
	if (ipv6_enabled()) {
		if ((f = popen("ip -6 neigh show", "r")) == NULL)
			syslog(LOG_ERR, "status-devices: failed to read IPv6 neighbor table");
		else {
			while (fgets(s, sizeof(s), f)) {
				if (sscanf(s, "%45s dev %15s lladdr %17s", ip, dev, mac) != 3)
					continue;

				if (strstr(s, " FAILED") || strstr(s, " INCOMPLETE"))
					continue;
				if (inet_pton(AF_INET6, ip, &addr) != 1)
					continue;
				if ((IN6_IS_ADDR_LINKLOCAL(&addr) &&
				     (!wan6face || !*wan6face || strcmp(dev, wan6face) != 0)) ||
				    IN6_IS_ADDR_LOOPBACK(&addr) ||
				    IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr))
					continue;

				if (strlen(mac) != 17 || strcmp(mac, "00:00:00:00:00:00") == 0)
					continue;
				valid_mac = 1;
				for (i = 0; i < 17; ++i) {
					if (((i + 1) % 3 == 0 && mac[i] != ':') ||
					    ((i + 1) % 3 != 0 && !isxdigit((unsigned char)mac[i]))) {
						valid_mac = 0;
						break;
					}
				}
				if (!valid_mac)
					continue;

				if (!inet_ntop(AF_INET6, &addr, ip_normalized, sizeof(ip_normalized)))
					continue;
				if ((resolve_addr(ip_normalized, host) != 0) || (strcmp(ip_normalized, host) == 0))
					memset(host, 0, sizeof(host));

				if ((c = strchr(host, '.')) != NULL)
					*c = 0;

				strupr(mac);
				js_dev = js_string(dev);
				js_host = js_string(host);
				web_printf("%c['%s','%s','%s','%s']", comma, ip_normalized, mac,
				           js_dev ? js_dev : "", js_host ? js_host : "");
				free(js_dev);
				free(js_host);
				comma = ',';
			}

			if ((status = pclose(f)) != 0)
				syslog(LOG_WARNING, "status-devices: IPv6 neighbor query exited with status %d", status);
		}
	}
	web_puts("];\n");
}
#endif /* TCONFIG_IPV6 */

/* checkme: any easier way to do this? */
static int get_wds_ifname(const struct ether_addr *ea, char *ifname)
{
	struct ifreq ifr;
	struct ether_addr e;
	int sd;
	unsigned int i;

	if ((sd = socket(PF_INET, SOCK_DGRAM, 0)) >= 0) {
		/* wds doesn't show up under SIOCGIFCONF; seems to start at 17 (?) */
		for (i = 1; i < 32; ++i) {
			ifr.ifr_ifindex = i;
			if ((ioctl(sd, SIOCGIFNAME, &ifr) == 0) && (strncmp(ifr.ifr_name, "wds", 3) == 0) && (wl_ioctl(ifr.ifr_name, WLC_WDS_GET_REMOTE_HWADDR, &e.octet, sizeof(e.octet)) == 0)) {
				if (memcmp(ea->octet, e.octet, sizeof(e.octet)) == 0) {
					close(sd);
					strlcpy(ifname, ifr.ifr_name, 16);
					return 1;
				}
			}
		}
		close(sd);
	}

	return 0;
}

#if !defined(TOMATO64) || defined(TOMATO64_BCM53XX)
static int get_wl_clients(int idx, int unit, int subunit, void *param)
{
	char *comma = param;
	unsigned int i;
	char *p, *wlif, *js_p;
	char buf[32], ifname[16];
	scb_val_t rssi;
#ifdef TCONFIG_BCMARM
	scb_val_t rate_backup;
#endif
	sta_info_t sti;
	int cmd, mac_list_size;
	struct maclist *mlist = NULL;

	mac_list_size = sizeof(struct maclist) + (MAX_CLIENTS_COUNT * sizeof(struct ether_addr)); /* buffer and length */
	if ((mlist = malloc(mac_list_size)) != NULL) {
		wlif = nvram_safe_get(wl_nvname("ifname", unit, subunit)); /* AB multiSSID */
		cmd = WLC_GET_ASSOCLIST;
		while (1) {
			mlist->count = MAX_CLIENTS_COUNT;
			if (wl_ioctl(wlif, cmd, mlist, mac_list_size) == 0) {
				if (mlist->count > MAX_CLIENTS_COUNT)
					mlist->count = MAX_CLIENTS_COUNT;

				for (i = 0; i < mlist->count; ++i) {
					memcpy(&rssi.ea, &(mlist->ea[i]), sizeof(struct ether_addr));
					rssi.val = 0;
					if (wl_ioctl(wlif, WLC_GET_RSSI, &rssi, sizeof(rssi)) != 0)
						continue;

					memset(&sti, 0, sizeof(sti)); /* reset */
					strlcpy((char *)&sti, "sta_info", sizeof(sti)); /* sta_info */
					memcpy((char *)&sti + 9, &(mlist->ea[i]), sizeof(struct ether_addr)); /* sta_info0<mac> */
					if (wl_ioctl(wlif, WLC_GET_VAR, &sti, sizeof(sti)) != 0)
						continue;
#ifdef TCONFIG_BCMARM
					/* check rate values of the driver */
					if ((sti.tx_rate == 0) && (sti.rx_rate == 0)) { /* if both values are empty */
						memcpy(&rate_backup.ea, &(mlist->ea[i]), sizeof(struct ether_addr));
						rate_backup.val = 0; /* reset */

						/* get backup values to show RX / TX values at the GUI */
						if (wl_ioctl(wlif, WLC_GET_RATE, &rate_backup, sizeof(rate_backup)) != 0)
							continue;

						/* rate_backup value contains link speed up+down */
						sti.tx_rate = rate_backup.val * 1000 / 2; /* assume symmetric up/down link and convert */
						sti.rx_rate = sti.tx_rate;
					}
#endif /* TCONFIG_BCMARM */
					p = wlif;
					if (sti.flags & WL_STA_WDS) {
						if (cmd != WLC_GET_WDSLIST)
							continue;

						if ((sti.flags & WL_WDS_LINKUP) == 0)
							continue;

						if (get_wds_ifname(&rssi.ea, ifname))
							p = ifname;
					}

					js_p = js_string(p);
					web_printf("%c['%s','%s',%d,%d,%d,%u,%d]", *comma, js_p ? js_p : "", ether_etoa(rssi.ea.octet, buf), rssi.val, sti.tx_rate, sti.rx_rate, sti.in, unit);
					free(js_p);
					*comma = ',';
				}
			}
			if (cmd == WLC_GET_WDSLIST)
				break;

			cmd = WLC_GET_WDSLIST;
		}
		free(mlist);
	}

	return 0;
}
#endif /* !TOMATO64 || TOMATO64_BCM53XX */

#ifdef TOMATO64
/* bcm53xx runs mac80211 alongside wl, so both emitters are built there and share the caller's comma */

struct wl_clients_ctx {
	char *comma;
	int radio;	/* logical phy the station's link runs on */
};

/* Callback function for wlhelper_foreach_station */
static int print_station(const char *ifname, int phy,
                          const struct wlhelper_station_info *station,
                          void *user_data)
{
	struct wl_clients_ctx *ctx = (struct wl_clients_ctx *)user_data;
	char *comma = ctx->comma;

	/* a mesh peer that is merely heard, not linked, is not a connected device */
	if (station->mesh_plink[0] && (strcmp(station->mesh_plink, "ESTAB") != 0))
		return 0; /* Continue iteration */

	/* Output format: ['ifname','MAC',signal,tx_rate,rx_rate,connected_time,phy,radio] */
	web_printf("%c['%s','%s',%d,%d,%d,%d,%d,%d]",
	           *comma,
	           ifname,
	           station->mac,
	           station->signal,
	           station->tx_bitrate,
	           station->rx_bitrate,
	           station->connected_time,
	           phy,
	           ctx->radio);

	*comma = ',';
	return 0; /* Continue iteration */
}

/* Callback for get_wl_clients_openwrt - processes each interface */
static int get_wl_clients_callback(const struct wlhelper_wif *w, void *user_data)
{
	struct wl_clients_ctx ctx = { .comma = (char *)user_data, .radio = w->radio };

	/*
	 * Iterate through all connected stations on this interface. As with
	 * WLC_GET_ASSOCLIST, on a client or bridge interface that is the upstream
	 * AP, which is how the router's own uplink gets its row in the list.
	 */
	wlhelper_wif_foreach_station(w, print_station, &ctx);

	return 0; /* Continue iteration */
}

static void get_wl_clients_openwrt(char *comma)
{
	/* Iterate through all enabled interfaces, whatever their mode */
	wlhelper_foreach_interface(WLHELPER_FILTER_ENABLED,
	                            get_wl_clients_callback,
	                            comma);
}
#endif /* TOMATO64 */

void asp_devlist(int argc, char **argv)
{
	FILE *f;
	char buf[1024], buf2[32], mac[32], ip[INET6_ADDRSTRLEN], hostname[256];
	struct in_addr lease_addr;
	char comma;
	char *host;
	unsigned long expires;
	int i, dhcp_enabled;
#ifdef TCONFIG_IPV6
	struct in6_addr lease_addr6;
	char comma6;
	char mac_status[16];
	int ipv6_dhcp_enabled;
#endif

	/* must be here for easier call via update.cgi. arg is ignored */
	asp_arplist(0, NULL);
#ifdef TCONFIG_IPV6
	asp_ipv6_neigh();
#endif
	asp_wlnoise(0, NULL);

	web_puts("wldev = [");
	comma = ' ';
#if !defined(TOMATO64) || defined(TOMATO64_BCM53XX)
	foreach_wif(1, &comma, get_wl_clients);
#endif /* !TOMATO64 || TOMATO64_BCM53XX */
#ifdef TOMATO64
	get_wl_clients_openwrt(&comma);
#endif /* TOMATO64 */
	web_puts("];\n");

	char *nvram_argv[] = {
		"wan_ifname,wan_iface,wan_proto,wan_ifnameX,wan_ifnames,wan_ipaddr,wan_hwaddr,wan_ppp_get_ip,wan_gateway_get,wan_gateway,wan_pptp_dhcp,wan_pptp_server_ip,"
		"lan_ifname,lan_ifnames,lan_ipaddr,lan_netmask,web_svg,web_css,cstats_enable,cstats_labels,dhcpd_static,wl_ifname,wl_mode,wl_radio,wl_nband,wl_wds_enable,ipv6_service,ipv6_radvd,ipv6_dhcpd,ipv6_lease_time,ipv6_pd_pltime"
	};

	asp_nvram(1, nvram_argv);

	web_puts("dhcpd_lease = [");

	dhcp_enabled = 0;
	for (i = 0; i < BRIDGE_COUNT; i++) {
		get_bridge_nvram_key(i, "proto", buf, sizeof(buf));
			if (nvram_match(buf, "dhcp")) {
				dhcp_enabled = 1;
				break;
			}
	}

#ifdef TCONFIG_IPV6
	ipv6_dhcp_enabled = ipv6_enabled() && nvram_get_int("ipv6_dhcpd");
#endif

	if (dhcp_enabled
#ifdef TCONFIG_IPV6
	    || ipv6_dhcp_enabled
#endif
	   ) {
		f_write(lease_file_tmp, NULL, 0, 0, 0666);

		/* dump the leases to a file */
		if (killall("dnsmasq", SIGUSR2) == 0) {
			/* helper in dnsmasq will remove this when it's done */
#ifndef TOMATO64
			f_wait_notexists(lease_file_tmp, 5);
#else /* TOMATO64 */
			f_micro_wait_exists(lease_file_tmp, 5000000, 1);
#endif /* TOMATO64 */
		}

		if ((f = fopen(lease_file, "r"))) {
			comma = ' ';
			while (fgets(buf, sizeof(buf), f)) {
				if (!dhcp_enabled ||
				    sscanf(buf, "%lu %31s %45s %255s", &expires, mac, ip, hostname) != 4 ||
				    inet_pton(AF_INET, ip, &lease_addr) != 1)
					continue;

				host = js_string((hostname[0] == '*') ? "" : hostname);
				if (expires == 0) {
					memset(buf2, 0, sizeof(buf2)); /* reset */
					strlcpy(buf2, "non-expiring", sizeof(buf2));
				}
				else
					reltime(expires, buf2, sizeof(buf2));

				web_printf("%c['%s','%s','%s','%s']", comma, (host ? host : ""), ip, mac, buf2);
				free(host);
				comma = ',';
			}
			fclose(f);
		}
	}
	web_puts("];\n");
#ifdef TCONFIG_IPV6
	web_puts("ipv6_dhcp = [");
	comma6 = ' ';
	if (ipv6_dhcp_enabled && (f = fopen(lease_file, "r"))) {
		while (fgets(buf, sizeof(buf), f)) {
			mac_status[0] = '\0';
			if (sscanf(buf, "%lu %31s %45s %255s %15s", &expires, mac, ip, hostname, mac_status) < 4 ||
			    inet_pton(AF_INET6, ip, &lease_addr6) != 1 ||
			    IN6_IS_ADDR_LINKLOCAL(&lease_addr6) || IN6_IS_ADDR_LOOPBACK(&lease_addr6) ||
			    IN6_IS_ADDR_MULTICAST(&lease_addr6) || IN6_IS_ADDR_UNSPECIFIED(&lease_addr6))
				continue;

			strupr(mac);
			host = js_string((hostname[0] == '*') ? "" : hostname);
			if (expires == 0) {
				memset(buf2, 0, sizeof(buf2)); /* reset */
				strlcpy(buf2, "non-expiring", sizeof(buf2));
			}
			else
				reltime(expires, buf2, sizeof(buf2));

			web_printf("%c['%s','%s','%s','%s','%s']", comma6, ip, mac,
			           host ? host : "", buf2,
			           strcmp(mac_status, "observed") == 0 ? "observed" : "");
			free(host);
			comma6 = ',';
		}
		fclose(f);
	}
	web_puts("];\n");
#endif
	if (dhcp_enabled
#ifdef TCONFIG_IPV6
	    || ipv6_dhcp_enabled
#endif
	   )
		unlink(lease_file);
#if defined(TCONFIG_BCMARM) || defined(TCONFIG_MIPSR2)
	web_puts("gc_time = ");
	memset(buf, 0, sizeof(buf));
	if (f_read_string("/proc/sys/net/ipv4/neigh/default/gc_stale_time", buf, sizeof(buf)) > 0)
		web_printf("%d", atoi(buf));
	else
#ifdef TCONFIG_BCMARM
		web_puts("65");
#else
		web_puts("125");
#endif

	web_puts(";");
#endif /* TCONFIG_BCMARM || TCONFIG_MIPSR2 */
}
