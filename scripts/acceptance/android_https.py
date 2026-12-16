"""Verify a fresh QA HTTPS connection after restoring Android connectivity."""

import json
import re


def confirm(folder, interfaces, fixture):
    """Use the guest driver's kill_switch_acceptance module, including its UID checks."""
    if len(interfaces) != 1 or not re.fullmatch(r"tun[0-9]+", interfaces[0]):
        raise ValueError("ambiguous Android VPN interface")
    uid = fixture.uid_for(fixture.PROBE)
    fixture.require_probe_in_vpn(uid)
    # The guest capture deadline starts *before* tcpdump reports readiness
    # (up to 7 s). The independent HTTPS probe then polls for up to 27 s.
    with fixture.capture(folder, fixture.TARGETS, 7 + 27 + 5):
        try:
            flows = fixture.probe_phase("recovered-after-probe-outage")
        finally:
            fixture.foreground()
    fixture.require_probe_in_vpn(uid)
    if not re.search(r"^0 packets dropped by kernel", (folder / "capture.log").read_text(), re.M):
        raise ValueError("incomplete Android packet capture")
    trace = (folder / "packets.log").read_text()
    verified = []
    results = []
    for flow in flows:
        begin = flow["begin"]
        finish = flow.get("finished") or {}
        tls = flow.get("tls_ready") or {}
        if finish.get("result") != "200" or not tls:
            continue
        start, end = begin["guest_epoch"], finish["guest_epoch"]
        rows = [p for p in fixture.matching_packets(trace, begin["ip"], begin["local_port"])
                if start - .1 <= float(p["epoch"]) <= end + .2]
        valid = (begin["ip"] in fixture.TARGETS and start <= tls["guest_epoch"] <= end
                 and rows and fixture.handshake_interfaces(rows) == interfaces
                 and all(p["interface"] in interfaces for p in rows))
        results.append(dict(begin=start, finished=end, packets=len(rows), verified=bool(valid)))
        if valid:
            verified.append(dict(uid=uid, port=begin["local_port"], tun=interfaces, status=200, time=end))
    (folder / "https-check.json").write_text(json.dumps(results, indent=2))
    if not verified:
        raise ValueError("no HTTPS 200 matched to VPN handshake")
    return verified
