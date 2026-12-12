#!/usr/bin/env python3
"""Verify explicit module inclusion/removal in a static archive or executable."""
import argparse
import json
import subprocess


# Witnesses for modules without an entry in a generated descriptor table.
# The linker may drop these from an executable when the fixture does not use
# them; archive verification checks both inclusion and absence.
IMPLEMENTATIONS = {
    "datagram_stream": "solaris_datagram_stream_open",
    "dns_cache": "solaris_dns_cache_create",
    "dns_exchange": "solaris_dns_exchange_start",
    "dns_hosts": "solaris_hosts_build",
    "dns_service": "solaris_dns_service_create",
    "dns_wire": "solaris_dns_wire_parse",
    "fakeip": "solaris_fakeip_create",
    "http_probe": "solaris_http_probe_start",
    "ip_packet": "solaris_ip_parse",
    "proxy_transport": "solaris_proxy_transport_init",
    "session": "solaris_session_pool_create",
    "sniff_client_hello": "solaris_sniff_client_hello",
    "stream_bridge": "solaris_stream_bridge_create",
    "stream_filter": "solaris_filter_open",
    "tls": "solaris_tls_open_ex",
    "uot": "solaris_uot_open",
    "xudp": "solaris_xudp_codec",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--archive", action="store_true")
    parser.add_argument("--enabled", nargs="*", default=[])
    args = parser.parse_args()
    with open(args.manifest, encoding="utf-8") as source:
        modules = json.load(source)["modules"]
    result = subprocess.run([args.nm, "-g", args.library], check=True, capture_output=True, text=True)
    defined = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and len(parts[-2]) == 1 and parts[-2].upper() != "U":
            defined.add(parts[-1].removeprefix("_"))
    for module in modules:
        expected = module["name"] in args.enabled
        symbols = []
        for field in ("descriptor", "stream_plugin", "tls_security", "dns_transport",
                      "sniff_descriptor", "sniff_stage", "probe_submit", "engine_service", "health_control",
                      "dns_config", "dns_runtime", "chain_config", "chain_runtime", "tun_backend", "tls_backend",
                      "tls_roots"):
            if field in module:
                symbols.append(module[field])
        for field in ("rule_descriptors", "inbound_descriptors", "group_descriptors"):
            symbols.extend(module.get(field, []))
        witness = IMPLEMENTATIONS.get(module["name"])
        if witness and (args.archive or not expected):
            symbols.append(witness)
        for symbol in symbols:
            if (symbol in defined) != expected:
                raise SystemExit(f"{symbol}: expected {'present' if expected else 'absent'} in {args.library}")
    print("static module symbols match enabled manifest entries")


if __name__ == "__main__":
    main()
