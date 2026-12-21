#!/usr/bin/env python3
"""Test USB network binding using a simulated sysfs and ip command."""

import os
from pathlib import Path
import subprocess
import tempfile


SCRIPT = Path(__file__).resolve().parents[2] / "package/tomato64-helper-scripts/usr/bin/usb-net-bind"
SET_DEVS = SCRIPT.with_name("set_devs_rpi4")
FAKE_IP = """#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ["USB_NET_SYS_NET"])
args = sys.argv[1:]
if os.environ.get("USB_TEST_FAIL_IP") == "add" and args[:3] == ["link", "add", "name"]:
    sys.exit(1)
if args[:3] == ["link", "set", "dev"] and args[4:] == ["down"]:
    sys.exit(0)
if args[:3] == ["link", "set", "dev"] and args[4] == "address":
    target = root / args[3]
    if not target.exists():
        sys.exit(1)
    (target / "address").write_text(args[5] + "\\n")
    sys.exit(0)
if args[:3] == ["link", "set", "dev"] and args[4] == "name":
    source, target = root / args[3], root / args[5]
    if not source.exists() or target.exists():
        sys.exit(1)
    source.rename(target)
    sys.exit(0)
if args[:3] == ["link", "add", "name"] and args[4:] == ["type", "dummy"]:
    target = root / args[3]
    if target.exists():
        sys.exit(1)
    target.mkdir()
    (target / "dummy").write_text("1")
    sys.exit(0)
sys.exit(1)
"""
FAKE_NVRAM = """#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ["USB_TEST_NVRAM"])
if sys.argv[1] == "get":
    path = root / sys.argv[2]
    print(path.read_text() if path.exists() else "", end="")
elif sys.argv[1] == "set":
    key, value = sys.argv[2].split("=", 1)
    (root / key).write_text(value)
else:
    sys.exit(1)
"""


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.net = self.root / "net"
        self.net.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in {
            "ip": FAKE_IP,
            "sleep": "#!/bin/sh\nexit 0\n",
            "logger": "#!/bin/sh\nexit 0\n",
            "nvram": FAKE_NVRAM,
        }.items():
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)
        self.env = os.environ.copy()
        self.env["USB_NET_SYS_NET"] = str(self.net)
        self.env["PATH"] = str(self.bin) + ":" + self.env["PATH"]

    def adapter(self, name, serial, mac, number="00", assign_type="0"):
        device = self.root / ("device-" + name)
        device.mkdir()
        (device / "idVendor").write_text("0bda\n")
        (device / "idProduct").write_text("8153\n")
        (device / "serial").write_text(serial + "\n")
        interface = device / "interface"
        interface.mkdir()
        (interface / "bInterfaceNumber").write_text(number + "\n")
        netdev = device / "netdev"
        netdev.mkdir()
        (netdev / "device").symlink_to(interface, target_is_directory=True)
        (netdev / "address").write_text(mac + "\n")
        (netdev / "addr_assign_type").write_text(assign_type + "\n")
        (self.net / name).symlink_to(netdev, target_is_directory=True)

    def apply(self, bindings, success=True):
        result = subprocess.run(
            ["sh", str(SCRIPT), "apply", bindings],
            env=self.env, text=True, capture_output=True, check=False,
        )
        assert (result.returncode == 0) == success, result.stderr
        return result

    def serial(self, name):
        return (self.net / name / "device" / ".." / "serial").read_text().strip()


def fixture():
    tmp = tempfile.TemporaryDirectory()
    return tmp, Fixture(tmp.name)


def test_swapped_devices():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "B", "00:11:22:33:44:02")
        f.adapter("eth2", "A", "00:11:22:33:44:01")
        f.apply("eth1=usb:0BDA:8153:00:A eth2=usb:0bda:8153:00:B")
        assert f.serial("eth1") == "A"
        assert f.serial("eth2") == "B"


def test_missing_device_and_collision():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "B", "00:11:22:33:44:02")
        f.apply("eth1=usb:0bda:8153:00:A eth2=usb:0bda:8153:00:B")
        assert (f.net / "eth1" / "dummy").exists()
        assert f.serial("eth2") == "B"


def test_ambiguous_identity():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "duplicate", "00:11:22:33:44:01")
        f.adapter("eth2", "duplicate", "00:11:22:33:44:02")
        f.apply("eth1=usb:0bda:8153:00:duplicate")
        assert (f.net / "eth1" / "dummy").exists()
        assert f.serial("usbq0") == "duplicate"
        assert f.serial("eth2") == "duplicate"


def test_mac_and_duplicate_source():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "A", "00:11:22:33:44:01")
        f.apply("eth1=usb:0bda:8153:00:A eth2=mac:00:11:22:33:44:01")
        assert (f.net / "eth1" / "dummy").exists()
        assert (f.net / "eth2" / "dummy").exists()
        assert f.serial("usbq0") == "A"

    tmp, f = fixture()
    with tmp:
        f.adapter("eth2", "", "00:11:22:33:44:01")
        f.apply("eth1=mac:00:11:22:33:44:01")
        assert f.serial("eth1") == ""


def test_unsafe_input():
    tmp, f = fixture()
    with tmp:
        (f.net / "eth1").mkdir()
        f.apply("eth1=usb:0bda:8153:00:A", success=False)
        assert (f.net / "eth1").is_dir()
        f.apply("eth0=usb:0bda:8153:00:A", success=False)
        f.apply("eth2=usb:0bda:8153:00:A eth2=mac:00:11:22:33:44:01", success=False)
        f.apply("eth2=mac:01:11:22:33:44:01", success=False)
        f.apply("eth2=mac:00:00:00:00:00:00", success=False)

    tmp, f = fixture()
    with tmp:
        f.env["USB_TEST_FAIL_IP"] = "add"
        result = f.apply("eth1=usb:0bda:8153:00:A", success=False)
        assert "cannot reserve unavailable eth1" in result.stderr


def test_nonpermanent_mac_is_not_used():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "A", "00:11:22:33:44:01", assign_type="3")
        f.apply("eth1=mac:00:11:22:33:44:01")
        assert (f.net / "eth1" / "dummy").exists()
        assert f.serial("usbq0") == "A"


def test_missing_adapter_does_not_replace_saved_mac():
    tmp, f = fixture()
    with tmp:
        f.adapter("eth1", "B", "00:11:22:33:44:02")
        nvram = f.root / "nvram"
        nvram.mkdir()
        f.env["USB_TEST_NVRAM"] = str(nvram)
        f.env["USB_TEST_IFTAB"] = str(f.root / "iftab")
        for key, value in {
            "usb_net_bindings": "eth1=usb:0bda:8153:00:A eth2=usb:0bda:8153:00:B",
            "set_macs": "2",
            "eth1macaddr": "02:00:00:00:00:01",
            "eth2macaddr": "02:00:00:00:00:02",
        }.items():
            (nvram / key).write_text(value)
        ops = f.root / "nvram_ops"
        ops.write_text('alias NG="nvram get"\nalias NS="nvram set"\n')
        f.env["USB_TEST_NVRAM_OPS"] = str(ops)
        (f.bin / "usb-net-bind").symlink_to(SCRIPT)
        source = SET_DEVS.read_text()
        source = source.replace("/usr/sbin/nvram_ops", "$USB_TEST_NVRAM_OPS")
        source = source.replace("/sys/class/net", "$USB_NET_SYS_NET")
        source = source.replace("/etc/iftab", "$USB_TEST_IFTAB")
        source = source.replace("/tmp/usb-net-bind-rpi4", str(f.root / "usb-net-bind-rpi4"))
        script = f.root / "set_devs_rpi4"
        script.write_text(source)
        result = subprocess.run(
            ["sh", str(script)], env=f.env, text=True, capture_output=True, check=False,
        )
        assert result.returncode == 0, result.stderr
        assert (f.net / "eth1" / "dummy").exists()
        assert (nvram / "eth1macaddr").read_text() == "02:00:00:00:00:01"
        assert (f.net / "eth2" / "address").read_text().strip() == "02:00:00:00:00:02"
        assert not (f.root / "iftab").exists()


if __name__ == "__main__":
    test_swapped_devices()
    test_missing_device_and_collision()
    test_ambiguous_identity()
    test_mac_and_duplicate_source()
    test_unsafe_input()
    test_nonpermanent_mac_is_not_used()
    test_missing_adapter_does_not_replace_saved_mac()
    print("PASS: USB network binding")
