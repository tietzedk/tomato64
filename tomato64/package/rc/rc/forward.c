/*
 *
 * Tomato Firmware
 * Copyright (C) 2006-2009 Jonathan Zarate
 *
 * Fixes/updates (C) 2018 - 2026 pedro
 * https://freshtomato.org/
 *
 */


#include "rc.h"

#include <arpa/inet.h>

extern char chain_wan_prerouting[];

static const char tcpudp[2][4] = {"tcp", "udp"};


void ipt_forward(ipt_table_t table, int geozones_ready)
{
	char *nv, *nvp, *b;
	const char *proto, *saddr, *xports, *iport, *iaddr, *desc, *zone;
	const char *c;
	const char *mdport;
	int i, n, fields, geozone;
	char ip[64];
	char src[64];
	char set_name[16];

	nvp = nv = strdup(nvram_safe_get("portforward"));
	if (!nv)
		return;

	while ((b = strsep(&nvp, ">")) != NULL) {
		/*
		 * 1<3<71.72.73.74<30,40-45<60<192.168.1.5<desc
		 *
		 * 1 = enabled
		 * 3 = tcp & udp
		 * 71.72.73.74 = src addr
		 * 30,40-45 = ext port
		 * 60 = int port
		 * 192.168.1.5 = dst addr
		 * desc = desc
		 */
		fields = vstrsep(b, "<", &c, &proto, &saddr, &xports, &iport, &iaddr, &desc, &zone);
		if ((fields < 7) || (*c != '1'))
			continue;

		geozone = 0;
		if (fields >= 8 && zone && *zone) {
			if (zone[1] || zone[0] < '0' || zone[0] > '8')
				geozone = -1;
			else
				geozone = zone[0] - '0';
		}

		memset(src, 0 ,64);
		if (!ipt_addr(src, sizeof(src), saddr, "src", IPT_V4, 1, "IPv4 port forwarding", desc))
			continue;

		memset(ip, 0, 64);
		if (host_addrtypes(iaddr, IPT_V4) != IPT_V4) {
			ipt_log_unresolved(iaddr, "IPv4", "IPv4 port forwarding", desc);
			continue;
		}
		strlcpy(ip, iaddr, sizeof(ip));

		mdport = (strchr(xports, ',') != NULL) ? "-m multiport --dports" : "--dport";
		for (i = 0; i < 2; ++i) {
			if ((1 << i) & (*proto - '0')) {
				c = tcpudp[i];
				if (table == IPT_TABLE_NAT) {
					ipt_write("-A %s -p %s %s %s %s -j DNAT --to-destination %s%s%s\n",
					          chain_wan_prerouting,
					          c,
					          src,
					          mdport, xports,
					          ip,  *iport ? ":" : "", iport);

					if (nvram_get_int("nf_loopback") == 1) {
						for (n = 0; n < wanfaces[0].count; ++n) {
							if (*(wanfaces[0].iface[n].name))
								ipt_write("-A POSTROUTING -p %s %s %s -s %s/%s -d %s -j SNAT --to-source %s\n",
								          c,
								          mdport, *iport ? iport : xports,
								          nvram_safe_get("lan_ipaddr"), /* corrected by ipt */
								          nvram_safe_get("lan_netmask"),
								          ip,
								          wanfaces[0].iface[n].ip);
						}
					}
				}
				else { /* filter */
					if (geozone < 0 || (geozone && !geozones_ready))
						continue;
					else if (geozone) {
						snprintf(set_name, sizeof(set_name), "geo%uv4", (unsigned int)geozone);
						ipt_write("-A wanin %s -p %s -m %s -d %s %s %s -m set --match-set %s src -j %s\n",
						          src,
						          c,
						          c,
						          ip,
						          mdport, *iport ? iport : xports,
						          set_name,
						          chain_in_accept);
					}
					else
						ipt_write("-A wanin %s -p %s -m %s -d %s %s %s -j %s\n",
						          src,
						          c,
						          c,
						          ip,
						          mdport, *iport ? iport : xports,
						          chain_in_accept);
				}
			}
		}
	}
	free(nv);
}

void ipt_triggered(ipt_table_t table)
{
	char *nv, *nvp, *b;
	const char *proto, *mports, *fports;
	const char *c;
	char *p;
	int i;
	int first;
	char s[256];

	nvp = nv = strdup(nvram_safe_get("trigforward"));
	if (!nv)
		return;

	first = 1;
	while ((b = strsep(&nvp, ">")) != NULL) {
		if ((vstrsep(b, "<", &c, &proto, &mports, &fports) < 4) || (*c != '1'))
			continue;

		for (i = 0; i < 2; ++i) {
			if ((1 << i) & (*proto - '0')) {
				if (first) {
					/* should only be created if there is at least one enabled */
					if (table == IPT_TABLE_NAT) {
						ipt_write("-A %s -j TRIGGER --trigger-type dnat\n", chain_wan_prerouting);
						goto exit;
					}

					ipt_write(":triggers - [0:0]\n"
					          "-A wanout -j triggers\n"
					          "-A wanin -j TRIGGER --trigger-type in\n");

					first = 0;
				}
				memset(s, 0, 256);
				strlcpy(s, mports, sizeof(s));
				if ((p = strchr(s, ':')) != NULL)
					*p = '-';
				if ((p = strchr(fports, ':')) != NULL)
					*p = '-';

				c = tcpudp[i];
				ipt_write("-A triggers -p %s -m %s --dport %s "
				          "-j TRIGGER --trigger-type out --trigger-proto %s --trigger-match %s --trigger-relate %s\n",
				          c, c, mports,
				          c, s, fports);
				/* can't use multiport... trigger-match must be set to the same
				 * ports as dport since it's used to refresh timer during inbound
				 */
			}
		}
	}

exit:
	free(nv);
}

#ifdef TCONFIG_IPV6
static int ipv6_dnat_port(const char *s)
{
	char *end;
	long n;

	if (!s || !*s || !isdigit((unsigned char)*s))
		return 0;
	n = strtol(s, &end, 10);
	return *end == '\0' && n >= 1 && n <= 65535;
}

int ip6t_dnat(int nat, int geozones_ready)
{
	char *nv, *nvp, *b, *end;
	const char *enabled, *source, *external, *xport, *protocol, *target, *dport, *zone, *desc;
	const char *iface, *p;
	struct in6_addr external_addr, target_addr;
	char ext_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN], set_match[64];
	long bridge, geo;
	int i;

	nvp = nv = strdup(nvram_safe_get("ipv6_dnat"));
	if (!nv) {
		syslog(LOG_ERR, "IPv6 DNAT: cannot read rules");
		return 0;
	}
	while ((b = strsep(&nvp, ">")) != NULL) {
		if (!*b)
			continue;
		if (vstrsep(b, "<", &enabled, &source, &external, &xport, &protocol,
		            &target, &dport, &zone, &desc) != 9) {
			syslog(LOG_ERR, "IPv6 DNAT: malformed rule");
			continue;
		}
		if (strcmp(enabled, "1"))
			continue;
		if (!strcmp(source, "wan"))
			iface = wan6face;
		else {
			bridge = strtol(source, &end, 10);
			if (!*source || *end || bridge < 0 || bridge >= BRIDGE_COUNT) {
				syslog(LOG_ERR, "IPv6 DNAT: invalid source in rule \"%s\"", desc);
				continue;
			}
			iface = lanface[bridge];
		}
		if (!*iface) {
			syslog(LOG_WARNING, "IPv6 DNAT: source interface unavailable for rule \"%s\"", desc);
			continue;
		}
		for (p = iface; *p; p++)
			if (!isalnum((unsigned char)*p) && !strchr("_.-:@", *p))
				break;
		if (*p || !ipv6_dnat_port(xport) || !ipv6_dnat_port(dport) ||
		    (strcmp(protocol, "tcp") && strcmp(protocol, "udp") && strcmp(protocol, "both")) ||
		    inet_pton(AF_INET6, external, &external_addr) != 1 ||
		    inet_pton(AF_INET6, target, &target_addr) != 1 ||
		    IN6_IS_ADDR_UNSPECIFIED(&external_addr) || IN6_IS_ADDR_MULTICAST(&external_addr) ||
		    IN6_IS_ADDR_LINKLOCAL(&external_addr) || IN6_IS_ADDR_LOOPBACK(&external_addr) ||
		    IN6_IS_ADDR_UNSPECIFIED(&target_addr) || IN6_IS_ADDR_MULTICAST(&target_addr) ||
		    IN6_IS_ADDR_LINKLOCAL(&target_addr) || IN6_IS_ADDR_LOOPBACK(&target_addr)) {
			syslog(LOG_ERR, "IPv6 DNAT: invalid rule \"%s\"", desc);
			continue;
		}
		geo = strtol(zone, &end, 10);
		if (!*zone || *end || geo < 0 || geo > 8 || (geo && !geozones_ready)) {
			syslog(LOG_ERR, "IPv6 DNAT: unavailable or invalid zone in rule \"%s\"", desc);
			continue;
		}
		inet_ntop(AF_INET6, &external_addr, ext_ip, sizeof(ext_ip));
		inet_ntop(AF_INET6, &target_addr, dst_ip, sizeof(dst_ip));
		if (geo)
			snprintf(set_match, sizeof(set_match), "-m set --match-set geo%ldv6 src", geo);
		else
			*set_match = '\0';
		for (i = 0; i < 2; i++) {
			if (strcmp(protocol, "both") && strcmp(protocol, tcpudp[i]))
				continue;
			if (nat)
				ip6t_write("-A T64V6_DNAT -i %s -d %s -p %s --dport %s %s -j DNAT --to-destination [%s]:%s\n",
				           iface, ext_ip, tcpudp[i], xport, set_match, dst_ip, dport);
			else
				ip6t_write("-A FORWARD -i %s -d %s -p %s --dport %s -m conntrack --ctstate DNAT --ctorigdst %s --ctorigdstport %s %s -j ACCEPT\n",
				           iface, dst_ip, tcpudp[i], dport, ext_ip, xport, set_match);
		}
	}
	free(nv);
	return 1;
}

void ip6t_forward(int geozones_ready)
{
	char *nv, *nvp, *b;
	const char *proto, *saddr, *daddr, *dports, *desc, *zone;
	const char *c;
	const char *mdport;
	int i, fields, geozone;
	char src[128];
	char dst[128];
	char set_name[16];

	nvp = nv = strdup(nvram_safe_get("ipv6_portforward"));
	if (!nv)
		return;

	while ((b = strsep(&nvp, ">")) != NULL) {
		/*
		 * 1<3<2001:23:45:67::/64<2600:abc:def:123::1<30,40-45<desc
		 *
		 * 1 = enabled
		 * 3 = tcp & udp
		 * 2001:23:45:67::/64 = src addr
		 * 2600:abc:def:123::1 or 2001:10:11:12::/112 = dst addr (optional)
		 * 30,40-45 = dst port
		 * desc = desc
		 */
		fields = vstrsep(b, "<", &c, &proto, &saddr, &daddr, &dports, &desc, &zone);
		if ((fields < 6) || (*c != '1'))
			continue;

		geozone = 0;
		if (fields >= 7 && zone && *zone) {
			if (zone[1] || zone[0] < '0' || zone[0] > '8')
				geozone = -1;
			else
				geozone = zone[0] - '0';
		}
		if (geozone < 0 || (geozone && !geozones_ready))
			continue;

		if (!ipt_addr(src, sizeof(src), saddr, "src", IPT_V6, 1, "IPv6 port forwarding", desc))
			continue;

		if (!ipt_addr(dst, sizeof(dst), daddr, "dst", IPT_V6, 1, "IPv6 port forwarding", desc))
			continue;

		mdport = (strchr(dports, ',') != NULL) ? "-m multiport --dports" : "--dport";
		for (i = 0; i < 2; ++i) {
			if ((1 << i) & (*proto - '0')) {
				c = tcpudp[i];
				if (geozone) {
					snprintf(set_name, sizeof(set_name), "geo%uv6", (unsigned int)geozone);
					ip6t_write("-A wanin %s -p %s -m %s %s%s %s %s -m set --match-set %s src -j %s\n",
					           src,
					           c,
					           c,
					           (*daddr) ? "-d " : "", daddr,
					           mdport, dports,
					           set_name,
					           chain_in_accept);
				}
				else
					ip6t_write("-A wanin %s -p %s -m %s %s%s %s %s -j %s\n",
					           src,
					           c,
					           c,
					           (*daddr) ? "-d " : "", daddr,
					           mdport, dports,
					           chain_in_accept);
			}
		}
	}
	free(nv);
}
#endif
