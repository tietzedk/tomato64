#!/usr/bin/env python3
"""Exercise the service watchdog with simulated processes and timers."""

from pathlib import Path
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[2] / "package/rc/rc/services.c").read_text()
rc_source = (Path(__file__).resolve().parents[2] / "package/rc/rc/rc.c").read_text()
listener = source[source.index("int watchdog_listener_running("):source.index("static void watchdog_schedule(")]
schedule = source[source.index("static void watchdog_schedule("):source.index("static void check_httpd(")]
start = source.index("#ifdef TCONFIG_TOR\nstatic void watchdog_start_tor(")
watchdog = source[start:source.index("#endif /* TOMATO64 */", start)]
start = rc_source.index("int serialize_restart(")
serializer = rc_source[start:rc_source.index("/* replace -A", start)]

stubs = r"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/types.h>

#define TCONFIG_STUBBY
#define TCONFIG_UPNP
#define TCONFIG_IRQBALANCE
#define TCONFIG_HAVEGED
#define TCONFIG_SNMP
#define TCONFIG_TOR
#define TCONFIG_OPENVPN
#define TCONFIG_DNSCRYPT
#define TCONFIG_IPV6
#define TCONFIG_NGINX
#define TCONFIG_BT
#define OVPN_CLIENT_COUNT 3
#define OVPN_SERVER_COUNT 4
#define MWAN_MAX 4
#define IPV6_NATIVE_DHCP 1
#define LOG_ERR 3

static long now = 100;
static int stubby_running, upnp_running, stubby_starts, upnp_starts;
static int dropbear_listener, dropbear_starts, dropbear_workers;
static int rstats_starts;
static int vpn_starts[4], vpn_running[4];
static int dns_running[2], dns_starts[2];
static int mysql_pending, mysql_starts, mysql_running;
static int syslog_running, klog_running, logging_starts;
static int dhcpc_starts, dhcpc_running, dhcpc_wrong_instance;
static const char *wifi_config;
static int wifi_daemons, wifi_relay;
static int fake_pid = 1, notifications;
static char state_files[64][128];
static int start_succeeds, debug_disabled;
static struct itimerval timer = { {0, 0}, {307, 0} };
static long get_uptime(void) { return now; }
static int pidof(const char *name) {
    if (!strcmp(name, "stubby")) return stubby_running ? 42 : -1;
    if (!strcmp(name, "miniupnpd")) return upnp_running ? 43 : -1;
    if (!strcmp(name, "dropbear")) return dropbear_workers ? 44 : -1;
    if (!strcmp(name, "mysqld")) return mysql_running ? 45 : -1;
    if (!strcmp(name, "syslogd")) return syslog_running ? 46 : -1;
    if (!strcmp(name, "klogd")) return klog_running ? 47 : -1;
    if (!strcmp(name, "ubusd") || !strcmp(name, "netifd") ||
        !strcmp(name, "hostapd") || !strcmp(name, "hostapd_cli") ||
        !strcmp(name, "wpa_supplicant")) return wifi_daemons ? 48 : -1;
    if (!strcmp(name, "phy0-sta0")) return wifi_relay ? 49 : -1;
    if (!strncmp(name, "vpnclient", 9) && name[9] >= '1' && name[9] <= '3')
        return vpn_running[name[9] - '0'] ? 50 : -1;
    return -1;
}
static int watchdog_listener_running(const char *pidfile, const char *name) {
    if (!strcmp(name, "dnscrypt-proxy")) {
        if (!strcmp(pidfile, "/var/run/dnscrypt4.pid")) return dns_running[0];
        if (!strcmp(pidfile, "/var/run/dnscrypt6.pid")) return dns_running[1];
        assert(0);
    }
    assert(!strcmp(pidfile, "/var/run/dropbear.pid"));
    assert(!strcmp(name, "dropbear"));
    return dropbear_listener;
}
static const char *watchdog_listener_pidfile(const char *name) {
    return !strcmp(name, "dropbear") ? "/var/run/dropbear.pid" : NULL;
}
static int f_read_string(const char *path, char *out, int size) {
    if (!strcmp(path, "/var/run/rc-watchdog/wifi-required") && wifi_config) {
        snprintf(out, size, "%s", wifi_config);
        return strlen(out);
    }
    if (!strcmp(path, "/etc/mysql/child.pid") && mysql_pending) {
        snprintf(out, size, "42");
        return 2;
    }
    if (!strcmp(path, "/var/run/udhcpc-wan2.pid") && dhcpc_running) {
        snprintf(out, size, "52");
        return 2;
    }
    return 0;
}
static int f_read(const char *path, void *out, int size) {
    const char *arg = dhcpc_wrong_instance ? "/var/run/udhcpc-wan.pid" : "/var/run/udhcpc-wan2.pid";
    int n = strlen(arg) + 1;
    assert(!strcmp(path, "/proc/52/cmdline") && size >= n);
    memcpy(out, arg, n);
    return n;
}
static char *psname(int pid, char *out, int size) { snprintf(out, size, "udhcpc"); return out; }
static int ppid(int pid) { return 1; }
static int fake_f_exists(const char *path) {
    for (int i = 0; i < 64; i++)
        if (!strcmp(state_files[i], path)) return 1;
    return 0;
}
static int f_write_string(const char *path, const char *value, int flags, int mode) {
    for (int i = 0; i < 64; i++) {
        if (!state_files[i][0] || !strcmp(state_files[i], path)) {
            snprintf(state_files[i], sizeof(state_files[i]), "%s", path);
            return 1;
        }
    }
    return -1;
}
static int fake_unlink(const char *path) {
    for (int i = 0; i < 64; i++)
        if (!strcmp(state_files[i], path)) { state_files[i][0] = 0; return 0; }
    errno = ENOENT;
    return -1;
}
static int fake_mkdir(const char *path, int mode) { return 0; }
static int fake_getpid(void) { return fake_pid; }
static int fake_kill(int pid, int sig) { assert(pid == 1 && sig == SIGALRM); notifications++; return 0; }
#define f_exists fake_f_exists
#define mkdir fake_mkdir
#define unlink fake_unlink
#define getpid fake_getpid
#define kill fake_kill
static int nvram_contains_word(const char *key, const char *name) {
    return debug_disabled && !strcmp(name, "stubby");
}
static void logmsg(int level, const char *format, ...) {}
static int fake_getitimer(int which, struct itimerval *out) { *out = timer; return 0; }
static int fake_setitimer(int which, const struct itimerval *in, struct itimerval *old) {
    timer = *in;
    return 0;
}
#define getitimer fake_getitimer
#define setitimer fake_setitimer
static void start_stubby(void) { stubby_starts++; stubby_running = start_succeeds; }
static void start_upnp(void) { upnp_starts++; upnp_running = start_succeeds; }
static void start_udpxy(void) {}
static void reload_wifi(void) {}
static void start_irqbalance(void) {}
static void start_haveged(void) {}
static void start_snmp(void) {}
static void start_tor(int force) { assert(force == 1); }
static void start_sshd(void) { dropbear_starts++; dropbear_listener = start_succeeds; }
static void start_telnetd(void) {}
static void start_syslog(void) { logging_starts++; syslog_running = klog_running = 1; }
static void start_dhcpc_lan(void) {}
static void start_dhcpc(char *prefix) {
    assert(!strcmp(prefix, "wan2"));
    dhcpc_starts++;
    dhcpc_running = 1;
    dhcpc_wrong_instance = 0;
}
static int get_ipv6_service(void) { return IPV6_NATIVE_DHCP; }
static void start_dhcp6c(void) {}
void watchdog_track(const char *service, int start);
static void start_rstats(int fresh) {
    assert(!fresh);
    rstats_starts++;
    watchdog_track("rstats", 0);
    watchdog_track("rstats", 1);
}
static void start_cstats(int fresh) {}
static void start_ovpn_client(int unit) {
    vpn_starts[unit]++;
    vpn_running[unit] = start_succeeds;
}
static void start_ovpn_server(int unit) {}
static void start_dnscrypt_family(int ipv6) {
    dns_starts[ipv6]++;
    dns_running[ipv6] = start_succeeds;
}
static void start_mysql(int force) { assert(force == 1); mysql_starts++; }
static void start_bittorrent(int force) { assert(force == 1); }
static int watchdog_nginx_running(void) { return 0; }
static void watchdog_start_nginx(void) {}
"""

tests = r"""
int main(void) {
    check_watched_services();
    assert(stubby_starts == 0 && upnp_starts == 0);

    watchdog_track("stubby", 1);
    watchdog_track("miniupnpd", 1);
    check_watched_services();
    assert(stubby_starts == 0 && timer.it_value.tv_sec == 3);

    now = 103;
    timer.it_value.tv_sec = 307;
    check_watched_services();
    assert(stubby_starts == 1 && upnp_starts == 1);
    assert(timer.it_value.tv_sec == 30);

    now = 110;
    timer.it_value.tv_sec = 0;
    timer.it_value.tv_usec = 500000;
    check_watched_services();
    assert(stubby_starts == 1 && upnp_starts == 1);
    assert(timer.it_value.tv_sec == 0 && timer.it_value.tv_usec == 500000);

    watchdog_track("miniupnpd", 0);
    debug_disabled = 1;
    now = 133;
    check_watched_services();
    assert(stubby_starts == 1 && upnp_starts == 1);
    debug_disabled = 0;
    start_succeeds = 1;
    check_watched_services();
    assert(stubby_starts == 2 && stubby_running && upnp_starts == 1);
    timer.it_value.tv_sec = 307;
    timer.it_value.tv_usec = 0;
    check_watched_services();
    assert(timer.it_value.tv_sec == 30);

    stubby_running = 0;
    now = 140;
    watchdog_track("stubby", 1);
    check_watched_services();
    assert(stubby_starts == 2);
    now = 163;
    check_watched_services();
    assert(stubby_starts == 3);

    watchdog_track("stubby", 0);
    stubby_running = 0;
    now = 300;
    check_watched_services();
    assert(stubby_starts == 3);

    watchdog_track("dropbear", 1);
    dropbear_workers = 1;
    now = 303;
    check_watched_services();
    assert(dropbear_starts == 1 && dropbear_listener);
    check_watched_services();
    assert(dropbear_starts == 1);
    watchdog_track("dropbear", 0);
    dropbear_listener = 0;
    now = 400;
    check_watched_services();
    assert(dropbear_starts == 1);

    watchdog_track("rstats", 1);
    now = 403;
    check_watched_services();
    assert(rstats_starts == 1);
    now = 406;
    check_watched_services();
    assert(rstats_starts == 1);
    now = 433;
    check_watched_services();
    assert(rstats_starts == 2);

    watchdog_track("rstats", 0);
    watchdog_track("vpnclient1", 1);
    watchdog_track("vpnclient2", 1);
    watchdog_track("vpnclient1", 0);
    now = 436;
    check_watched_services();
    assert(vpn_starts[1] == 0 && vpn_starts[2] == 1 && vpn_running[2]);
    vpn_running[2] = 0;
    now = 440;
    check_watched_services();
    assert(vpn_starts[2] == 1);
    now = 466;
    check_watched_services();
    assert(vpn_starts[2] == 2);

    watchdog_track("vpnclient2", 0);
    watchdog_track("dnscrypt4", 1);
    watchdog_track("dnscrypt6", 1);
    dns_running[0] = 1;
    now = 469;
    check_watched_services();
    assert(dns_starts[0] == 0 && dns_starts[1] == 1 && dns_running[1]);
    watchdog_track("dnscrypt6", 0);
    dns_running[1] = 0;
    now = 500;
    check_watched_services();
    assert(dns_starts[1] == 1);

    watchdog_track("dnscrypt4", 0);
    watchdog_track("mysqld", 1);
    mysql_pending = 1;
    now = 503;
    check_watched_services();
    assert(mysql_starts == 0);
    mysql_pending = 0;
    check_watched_services();
    assert(mysql_starts == 1);
    watchdog_track("mysqld", 0);
    now = 540;
    check_watched_services();
    assert(mysql_starts == 1);

    watchdog_track("logging", 1);
    syslog_running = 1;
    now = 543;
    check_watched_services();
    assert(logging_starts == 1 && syslog_running && klog_running);
    watchdog_track("logging", 0);

    fake_pid = 99;
    watchdog_track("stubby", 1);
    assert(notifications == 1);
    fake_pid = 1;
    now = 550;
    stubby_running = 0;
    check_watched_services();
    assert(stubby_starts == 3);
    now = 553;
    check_watched_services();
    assert(stubby_starts == 4);
    fake_pid = 99;
    watchdog_track("stubby", 0);
    fake_pid = 1;
    stubby_running = 0;
    now = 590;
    check_watched_services();
    assert(notifications == 2 && stubby_starts == 4);

    watchdog_track("dhcpc-wan2", 1);
    dhcpc_running = 1;
    dhcpc_wrong_instance = 1;
    now = 593;
    check_watched_services();
    assert(dhcpc_starts == 1 && !dhcpc_wrong_instance);
    check_watched_services();
    assert(dhcpc_starts == 1);
    watchdog_track("dhcpc-wan2", 0);

    wifi_config = "0\n";
    assert(watched_service_running("wifi"));
    wifi_config = "1 phy0-sta0\n";
    wifi_daemons = 1;
    assert(!watched_service_running("wifi"));
    wifi_relay = 1;
    assert(watched_service_running("wifi"));
    wifi_daemons = 0;
    assert(!watched_service_running("wifi"));
    puts("PASS: service watchdog lifecycle, backoff and timer checks");
}
"""

serializer_stubs = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#define TOMATO64
#define BUF_SIZE_32 32
#define LOG_DEBUG 7
#define LOG_WARNING 4
static int listener, current_pid = 1, dispatched;
static int getpid(void) { return current_pid; }
static int pidof(const char *name) { return 42; }
static int watchdog_listener_running(const char *path, const char *name) {
    assert(!strcmp(path, "/var/run/dropbear.pid"));
    assert(!strcmp(name, "dropbear"));
    return listener;
}
static const char *watchdog_listener_pidfile(const char *name) {
    return !strcmp(name, "dropbear") ? "/var/run/dropbear.pid" : NULL;
}
static void logmsg(int level, const char *format, ...) {}
static void start_service(const char *name) { dispatched++; }
static void stop_service(const char *name) { dispatched++; }
static size_t test_strlcpy(char *dst, const char *src, size_t size) {
    snprintf(dst, size, "%s", src);
    return strlen(src);
}
static size_t test_strlcat(char *dst, const char *src, size_t size) {
    size_t len = strlen(dst);
    snprintf(dst + len, size - len, "%s", src);
    return len + strlen(src);
}
#define strlcpy test_strlcpy
#define strlcat test_strlcat
"""

serializer_tests = r"""
int main(void) {
    assert(serialize_restart("dropbear", 1) == 0);
    listener = 1;
    assert(serialize_restart("dropbear", 1) == 1);
    listener = 0;
    assert(serialize_restart("stubby", 1) == 1);
    assert(serialize_restart("dropbear", 0) == 0);
    current_pid = 2;
    assert(serialize_restart("dropbear", 1) == 1 && dispatched == 1);
    puts("PASS: SSH listener serialization");
}
"""

listener_stubs = r"""
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
static char pidfile[32] = "42", process[32] = "dropbear";
static int parent = 1, file_exists = 1;
static int f_read_string(const char *path, char *out, int size) {
    if (!file_exists) return 0;
    snprintf(out, size, "%s", pidfile);
    return strlen(out);
}
static int ppid(int pid) { return parent; }
static char *psname(int pid, char *out, int size) {
    snprintf(out, size, "%s", process);
    return out;
}
"""

listener_tests = r"""
int main(void) {
    assert(watchdog_listener_running("/var/run/dropbear.pid", "dropbear"));
    strcpy(process, "other");
    assert(!watchdog_listener_running("/var/run/dropbear.pid", "dropbear"));
    strcpy(process, "dropbear");
    parent = 2;
    assert(!watchdog_listener_running("/var/run/dropbear.pid", "dropbear"));
    parent = 1;
    strcpy(pidfile, "invalid");
    assert(!watchdog_listener_running("/var/run/dropbear.pid", "dropbear"));
    file_exists = 0;
    assert(!watchdog_listener_running("/var/run/dropbear.pid", "dropbear"));
    puts("PASS: listener PID validation");
}
"""

with tempfile.TemporaryDirectory() as directory:
    executable = Path(directory) / "watchdog-test"
    subprocess.run(
        ["cc", "-std=gnu17", "-x", "c", "-", "-o", str(executable)],
        input=stubs + schedule + watchdog + tests,
        text=True,
        check=True,
    )
    subprocess.run([str(executable)], check=True)
    subprocess.run(
        ["cc", "-std=gnu17", "-x", "c", "-", "-o", str(executable)],
        input=listener_stubs + listener + listener_tests,
        text=True,
        check=True,
    )
    subprocess.run([str(executable)], check=True)
    subprocess.run(
        ["cc", "-std=gnu17", "-x", "c", "-", "-o", str(executable)],
        input=serializer_stubs + serializer + serializer_tests,
        text=True,
        check=True,
    )
    subprocess.run([str(executable)], check=True)
