"""Fresh Linux QA HTTPS probe after explicit Stop, independent of any blocked curl."""

import ipaddress
import json
import os
import subprocess
import sys
import time


def measure(address, interface, seconds=15):
    ip = str(ipaddress.IPv4Address(address))
    if not ipaddress.ip_address(ip).is_global:
        raise ValueError("use the public IPv4 address of example.com")
    start = time.monotonic()
    deadline = start + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            lookup = subprocess.run(
                ["ip", "-j", "route", "get", ip, "ipproto", "tcp", "dport", "443", "uid", str(os.getuid())],
                stdout=subprocess.PIPE, timeout=min(remaining, 2), check=False,
            )
        except subprocess.TimeoutExpired:
            continue
        routes = json.loads(lookup.stdout) if lookup.returncode == 0 else []
        if len(routes) == 1 and routes[0].get("dev") == interface and routes[0].get("prefsrc"):
            remaining = deadline - time.monotonic()
            if remaining < .05:
                break
            requested = time.time_ns() // 1_000_000
            try:
                response = subprocess.run(
                    ["curl", "-q", "-4fsS", "--noproxy", "*", "--resolve", f"example.com:443:{ip}",
                     "--output", "/dev/null", "--max-time", str(min(remaining, 3)),
                     "--write-out", "%{http_code} %{local_ip} %{local_port}", "https://example.com/"],
                    text=True, stdout=subprocess.PIPE, timeout=remaining, check=False,
                )
            except subprocess.TimeoutExpired:
                continue
            fields = response.stdout.split()
            if (response.returncode == 0 and len(fields) == 3 and fields[:2] == ["200", routes[0]["prefsrc"]]
                    and fields[2].isdigit() and 0 < int(fields[2]) <= 65535):
                return dict(request_ms=requested, direct_https_ms=time.time_ns() // 1_000_000,
                            interface=interface, local_port=int(fields[2]), status=200)
        time.sleep(max(0, min(.05, deadline - time.monotonic())))
    raise TimeoutError("no verified direct HTTPS after Stop")


if __name__ == "__main__":
    print(json.dumps(measure(*sys.argv[1:])))
