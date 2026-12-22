#!/usr/bin/env python3
"""Test generated local DNS hosts using the firmware's actual C functions."""

from pathlib import Path
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[2] / "package/rc/rc/dnsmasq.c").read_text()
start = source.index("#ifdef TOMATO64\nstatic int local_dns_hostname_valid")
end = source.index("#ifdef TCONFIG_DMZMAC", start)

stubs = r"""
#define _GNU_SOURCE
#define TOMATO64
#include <arpa/inet.h>
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_ERR 3
#define LOG_WARNING 4
static const char *dmhosts;
static const char *hosts = "", *wan_name = "", *wan2_name = "", *wan_ip = "203.0.113.1";
static unsigned int wan_count = 2, warnings;
static void logmsg(int level, const char *format, ...) {
    (void)format;
    if (level == LOG_WARNING) warnings++;
}
static const char *nvram_safe_get(const char *key) {
    if (!strcmp(key, "dnsmasq_local_hosts")) return hosts;
    if (!strcmp(key, "dnsmasq_wan_hostname")) return wan_name;
    if (!strcmp(key, "wan2_dns_hostname")) return wan2_name;
    if (!strcmp(key, "lan_ipaddr")) return "192.168.10.1";
    if (!strcmp(key, "wan_hostname")) return "router";
    abort();
}
static unsigned int mwan_active_num(void) { return wan_count; }
static void get_wan_prefix(unsigned int unit, char *out, size_t size) {
    snprintf(out, size, "wan%u", unit);
}
static const char *get_wanip(const char *prefix) {
    return !strcmp(prefix, "wan1") ? wan_ip : "198.51.100.2";
}
"""

tests = r"""
static char *generate(void) {
    FILE *f = write_static_hosts();
    assert(f && !fclose(f));
    f = fopen(dmhosts, "r");
    assert(f);
    char *result = calloc(1, 8192);
    assert(result);
    fread(result, 1, 8191, f);
    fclose(f);
    return result;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    dmhosts = argv[1];
    char *out = generate();
    assert(strstr(out, "192.168.10.1 router\n"));
    assert(strstr(out, "203.0.113.1 wan1-ip\n"));
    assert(strstr(out, "198.51.100.2 wan2-ip\n"));
    free(out);

    wan_name = "mail.example.net";
    hosts = "192.168.10.1 gateway gateway-lan\n"
            " 192.168.16.103\tneptun.example.net database.example.net\r\n"
            "192.168.10.101 mars.example.net\n";
    out = generate();
    assert(strstr(out, "203.0.113.1 mail.example.net\n"));
    assert(!strstr(out, "wan1-ip"));
    assert(strstr(out, "198.51.100.2 wan2-ip\n"));
    assert(strstr(out, "192.168.10.1 gateway gateway-lan\n"));
    assert(strstr(out, "neptun.example.net database.example.net"));
    assert(strstr(out, "192.168.10.101 mars.example.net\n"));
    free(out);

    wan2_name = "backup.example.net";
    out = generate();
    assert(strstr(out, "203.0.113.1 mail.example.net\n"));
    assert(strstr(out, "198.51.100.2 backup.example.net\n"));
    assert(!strstr(out, "wan2-ip"));
    free(out);

    wan2_name = "bad name";
    warnings = 0;
    out = generate();
    assert(strstr(out, "198.51.100.2 wan2-ip\n"));
    assert(warnings == 1);
    free(out);

    wan_ip = "203.0.113.9";
    out = generate();
    assert(strstr(out, "203.0.113.9 mail.example.net\n"));
    free(out);
    wan_ip = "0.0.0.0";
    wan_count = 0;
    out = generate();
    assert(strstr(out, "127.0.0.1 mail.example.net\n"));
    assert(!strstr(out, "wan2-ip"));
    free(out);

    wan_name = "bad\ninjection";
    hosts = "999.1.1.1 invalid\n"
            "192.168.1.1\n"
            "192.168.1.2 good bad#name\n"
            "192.168.1.3 valid.example\n"
            "192.168.1.4 -bad\n";
    warnings = 0;
    out = generate();
    assert(strstr(out, "127.0.0.1 wan1-ip\n"));
    assert(strstr(out, "192.168.1.3 valid.example\n"));
    assert(!strstr(out, "bad") && !strstr(out, "invalid"));
    assert(warnings == 5);
    free(out);
    assert(local_dns_hostname_valid("a.b-example"));
    assert(!local_dns_hostname_valid(".invalid"));
    assert(!local_dns_hostname_valid("invalid."));
    assert(!local_dns_hostname_valid("bad..example"));
    assert(!local_dns_hostname_valid("bad-.example"));
    return 0;
}
"""

with tempfile.TemporaryDirectory() as temp:
    temp = Path(temp)
    test_source = temp / "test.c"
    test_source.write_text(stubs + source[start:end] + tests)
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", str(test_source),
                    "-o", str(temp / "test")], check=True)
    subprocess.run([str(temp / "test"), str(temp / "hosts")], check=True)

print("Local DNS generation tests passed")
