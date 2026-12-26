# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import json
import sys
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

DEFAULT_BASE_URL = "http://127.0.0.1:7050"


def _int_auto_base(value: str) -> int:
    """Parse a decimal or hexadecimal integer (e.g. 16480, 0x4060)."""
    return int(value, 0)


def _request(args: argparse.Namespace, method: str, path: str, payload: dict | None = None) -> Any:
    """Call the API: /api/sv of the unified service, or /api of the standalone one (port 7051)."""
    base = args.base_url.rstrip("/")
    prefix = "/api" if args.standalone or urlsplit(base).port == 7051 else "/api/sv"
    req = Request(f"{base}{prefix}{path}", method=method)
    if payload is not None:
        req.data = json.dumps(payload).encode("utf-8")
        req.add_header("Content-Type", "application/json")
    try:
        with urlopen(req, timeout=20.0) as resp:  # stopping a sender takes up to 5 s
            return json.load(resp)
    except HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        try:
            text = json.loads(text)["detail"]
        except (ValueError, KeyError, TypeError):
            pass
        sys.exit(f"Error: {exc.code} {text}")
    except (OSError, ValueError) as exc:
        sys.exit(f"Error: {exc}")


def cmd_list(args: argparse.Namespace) -> None:
    flows = _request(args, "GET", "/flows")
    if not flows:
        print("No flows.")
        return
    for f in flows:
        name = f.get("name")
        interface = f.get("interface")
        src_mac = f.get("src_mac")
        dst_mac = f.get("dst_mac")
        svid = f.get("svid")
        running = f.get("running")

        if not getattr(args, "verbose", False):
            freq = f.get("freq_hz")
            fault = f.get("fault")
            extra = ""
            if freq is not None:
                extra += f" freq={freq}Hz"
            if fault is not None:
                extra += f" fault={fault}"

            print(
                f"{name}: iface={interface} {src_mac} -> {dst_mac} "
                f"svid={svid}{extra} running={running}"
            )
            continue

        # Verbose: every known field, VLAN and fault settings included.
        print(f"Flow {name}:")
        print(f"  iface         : {interface}")
        print(f"  src_mac       : {src_mac}")
        print(f"  dst_mac       : {dst_mac}")
        print(f"  svid          : {svid}")
        print(f"  appid         : {f.get('appid')}")
        print(f"  conf_rev      : {f.get('conf_rev')}")
        print(f"  running       : {running}")
        print(f"  smp_synch     : {f.get('smp_synch')}")
        print(f"  vlan_id       : {f.get('vlan_id')}")
        print(f"  vlan_priority : {f.get('vlan_priority')}")
        print(f"  freq_hz       : {f.get('freq_hz')}")
        print(f"  i_peak        : {f.get('i_peak')}")
        print(f"  v_peak        : {f.get('v_peak')}")
        print(f"  phase_deg     : {f.get('phase_deg')}")
        print(f"  fault         : {f.get('fault')}")
        print(f"  fault_i_peak  : {f.get('fault_i_peak')}")
        print(f"  fault_v_peak  : {f.get('fault_v_peak')}")
        print(f"  fault_phase_d : {f.get('fault_phase_deg')}")
        print(f"  fault_cycle_s : {f.get('fault_cycle_s')}")
        print(f"  fault_smpcnt  : {f.get('fault_smpcnt')}")
        print(f"  fault_offset_s: {f.get('fault_offset_s')}")
        print(f"  rt_isolation  : {f.get('seapath_isolation')}")
        print(f"  rt_scheduler  : {f.get('seapath_scheduler')}")
        print(f"  rt_priority   : {f.get('seapath_priority')}")
        print(f"  rt_cpu        : {f.get('seapath_cpu_cores')}")
        print()


def cmd_create(args: argparse.Namespace) -> None:
    payload = {
        "name": args.name,
        "interface": args.interface,
        "src_mac": args.src_mac,
        "dst_mac": args.dst_mac,
        "svid": args.svid,
        "appid": args.appid,
        "conf_rev": args.conf_rev,
        "fault": args.fault,
    }
    if args.smp_synch is not None:
        payload["smp_synch"] = args.smp_synch
    if args.vlan_id is not None:
        payload["vlan_id"] = args.vlan_id
    if args.vlan_priority is not None:
        payload["vlan_priority"] = args.vlan_priority
    if args.freq is not None:
        payload["freq_hz"] = args.freq
    if args.i_peak is not None:
        payload["i_peak"] = args.i_peak
    if args.v_peak is not None:
        payload["v_peak"] = args.v_peak
    if args.phase is not None:
        payload["phase_deg"] = args.phase
    if args.fault_i_peak is not None:
        payload["fault_i_peak"] = args.fault_i_peak
    if args.fault_v_peak is not None:
        payload["fault_v_peak"] = args.fault_v_peak
    if args.fault_phase is not None:
        payload["fault_phase_deg"] = args.fault_phase
    if args.fault_cycle is not None:
        payload["fault_cycle_s"] = int(args.fault_cycle)
    if args.fault_smpcnt is not None:
        payload["fault_smpcnt"] = args.fault_smpcnt
    if args.fault_offset is not None:
        payload["fault_offset_s"] = args.fault_offset
    if args.rt_priority is not None:
        payload["seapath_priority"] = args.rt_priority
    if args.rt_cpu is not None:
        payload["seapath_cpu_cores"] = args.rt_cpu
    if args.rt_isolation is not None:
        payload["seapath_isolation"] = args.rt_isolation
    if args.rt_scheduler is not None:
        payload["seapath_scheduler"] = args.rt_scheduler
    f = _request(args, "POST", "/flows", payload)
    print(
        f"Created flow {f['name']} on {f['interface']} "
        f"{f['src_mac']} -> {f['dst_mac']} svid={f['svid']}"
    )


def cmd_update(args: argparse.Namespace) -> None:
    payload = {
        "name": args.name,
        "interface": args.interface,
        "src_mac": args.src_mac,
        "dst_mac": args.dst_mac,
        "svid": args.svid,
        "appid": args.appid,
        "conf_rev": args.conf_rev,
        "fault": args.fault,
    }
    if args.smp_synch is not None:
        payload["smp_synch"] = args.smp_synch
    if args.vlan_id is not None:
        payload["vlan_id"] = args.vlan_id
    if args.vlan_priority is not None:
        payload["vlan_priority"] = args.vlan_priority
    if args.freq is not None:
        payload["freq_hz"] = args.freq
    if args.i_peak is not None:
        payload["i_peak"] = args.i_peak
    if args.v_peak is not None:
        payload["v_peak"] = args.v_peak
    if args.phase is not None:
        payload["phase_deg"] = args.phase
    if args.fault_i_peak is not None:
        payload["fault_i_peak"] = args.fault_i_peak
    if args.fault_v_peak is not None:
        payload["fault_v_peak"] = args.fault_v_peak
    if args.fault_phase is not None:
        payload["fault_phase_deg"] = args.fault_phase
    if args.fault_cycle is not None:
        payload["fault_cycle_s"] = int(args.fault_cycle)
    if args.fault_smpcnt is not None:
        payload["fault_smpcnt"] = args.fault_smpcnt
    if args.fault_offset is not None:
        payload["fault_offset_s"] = args.fault_offset
    if args.rt_priority is not None:
        payload["seapath_priority"] = args.rt_priority
    if args.rt_cpu is not None:
        payload["seapath_cpu_cores"] = args.rt_cpu
    if args.rt_isolation is not None:
        payload["seapath_isolation"] = args.rt_isolation
    if args.rt_scheduler is not None:
        payload["seapath_scheduler"] = args.rt_scheduler
    f = _request(args, "PUT", f"/flows/{quote(args.name, safe='')}", payload)
    print(
        f"Updated flow {f['name']} on {f['interface']} "
        f"{f['src_mac']} -> {f['dst_mac']} svid={f['svid']}"
    )


def cmd_delete(args: argparse.Namespace) -> None:
    _request(args, "DELETE", f"/flows/{quote(args.name, safe='')}")
    print(f"Deleted flow {args.name}")


def cmd_clear(args: argparse.Namespace) -> None:
    _request(args, "DELETE", "/flows")
    print("Deleted all flows")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="svctl",
        description="SV generator control CLI (talks to sv_service REST API)",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help="Base URL (unified: 7050, standalone SV: 7051)",
    )
    parser.add_argument(
        "--standalone", action="store_true", help="The URL is the standalone service on another port than 7051"
    )

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List flows")
    p_list.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show all details for each flow (including VLAN, fault params, etc.)",
    )
    p_list.set_defaults(func=cmd_list)

    p_create = sub.add_parser("create", help="Create a new flow")
    p_create.add_argument("name", help="Flow name (unique)")
    p_create.add_argument("interface", help="Network interface (e.g. eth0)")
    p_create.add_argument("src_mac", help="Source MAC aa:bb:cc:dd:ee:ff")
    p_create.add_argument("dst_mac", help="Destination MAC")
    p_create.add_argument("svid", help="svID")
    p_create.add_argument("--smp-synch", type=int, choices=[0, 1, 2])
    p_create.add_argument("--appid", type=_int_auto_base, required=True, help="APPID, required (decimal or 0x...)")
    p_create.add_argument("--conf-rev", type=_int_auto_base, required=True, help="confRev, required (decimal or 0x...)")
    p_create.add_argument("--vlan-id", type=int)
    p_create.add_argument("--vlan-priority", type=int)
    p_create.add_argument("--freq", type=float)
    p_create.add_argument("--i-peak", type=float)
    p_create.add_argument("--v-peak", type=float)
    p_create.add_argument("--phase", type=float)
    p_create.add_argument("--fault", action="store_true")
    p_create.add_argument("--fault-i-peak", type=float)
    p_create.add_argument("--fault-v-peak", type=float)
    p_create.add_argument("--fault-phase", type=float)
    p_create.add_argument("--fault-cycle", type=int, help="Period between fault starts (whole seconds)")
    p_create.add_argument("--fault-smpcnt", type=int, help="smpCnt of the first fault sample (0-4799)")
    p_create.add_argument("--fault-offset", type=int, help="Offset in seconds within the cycle")
    p_create.add_argument("--rt-priority", type=int, metavar="1-99", help="FIFO/RR real-time priority (default 80)")
    p_create.add_argument("--rt-cpu", metavar="CORES", help="CPU(s) for the taskset fallback, e.g. '4' or '4,5'")
    p_create.add_argument("--rt-isolation", choices=["exclusive_logical", "exclusive_physical", "shared"], help="seapath-alloc isolation mode")
    p_create.add_argument("--rt-scheduler", choices=["FIFO", "RR", "OTHER"], help="Real-time scheduler (default FIFO)")
    p_create.set_defaults(func=cmd_create)

    p_update = sub.add_parser("update", help="Update an existing flow")
    p_update.add_argument("name", help="Flow name")
    p_update.add_argument("interface", help="Network interface (e.g. eth0)")
    p_update.add_argument("src_mac", help="Source MAC aa:bb:cc:dd:ee:ff")
    p_update.add_argument("dst_mac", help="Destination MAC")
    p_update.add_argument("svid", help="svID")
    p_update.add_argument("--smp-synch", type=int, choices=[0, 1, 2])
    p_update.add_argument("--appid", type=_int_auto_base, required=True, help="APPID, required (decimal or 0x...)")
    p_update.add_argument("--conf-rev", type=_int_auto_base, required=True, help="confRev, required (decimal or 0x...)")
    p_update.add_argument("--vlan-id", type=int)
    p_update.add_argument("--vlan-priority", type=int)
    p_update.add_argument("--freq", type=float)
    p_update.add_argument("--i-peak", type=float)
    p_update.add_argument("--v-peak", type=float)
    p_update.add_argument("--phase", type=float)
    p_update.add_argument("--fault", action="store_true")
    p_update.add_argument("--fault-i-peak", type=float)
    p_update.add_argument("--fault-v-peak", type=float)
    p_update.add_argument("--fault-phase", type=float)
    p_update.add_argument("--fault-cycle", type=int, help="Period between fault starts (whole seconds)")
    p_update.add_argument("--fault-smpcnt", type=int, help="smpCnt of the first fault sample (0-4799)")
    p_update.add_argument("--fault-offset", type=int, help="Offset in seconds within the cycle")
    p_update.add_argument("--rt-priority", type=int, metavar="1-99", help="FIFO/RR real-time priority (default 80)")
    p_update.add_argument("--rt-cpu", metavar="CORES", help="CPU(s) for the taskset fallback, e.g. '4' or '4,5'")
    p_update.add_argument("--rt-isolation", choices=["exclusive_logical", "exclusive_physical", "shared"], help="seapath-alloc isolation mode")
    p_update.add_argument("--rt-scheduler", choices=["FIFO", "RR", "OTHER"], help="Real-time scheduler (default FIFO)")
    p_update.set_defaults(func=cmd_update)

    p_delete = sub.add_parser("delete", help="Delete a flow")
    p_delete.add_argument("name", help="Flow name")
    p_delete.set_defaults(func=cmd_delete)

    p_clear = sub.add_parser("clear", help="Delete all flows")
    p_clear.set_defaults(func=cmd_clear)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

