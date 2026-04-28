#!/usr/bin/env python3

import asyncio
import datetime
import asyncclick as click
from rich.console import Console
from rich.table import Column, Table
from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine,
    CommunityData,
    UdpTransportTarget,
    ContextData,
    ObjectType,
    ObjectIdentity,
    transport,
    walk_cmd,
)

# SNMP OID Trees
NIOS_OS = "1.3.6.1.2.1.1.1"
NIOS_HOSTNAME = "1.3.6.1.2.1.1.5"
MEMBER_UPTIME = "1.3.6.1.2.1.25.1.1"
HR_SW_RUN_NAME = "1.3.6.1.2.1.25.4.2.1.2"
HR_SW_RUN_PATH = "1.3.6.1.2.1.25.4.2.1.4"
HR_SW_RUN_PARAMETERS = "1.3.6.1.2.1.25.4.2.1.5"
HR_SW_RUN_STATUS = "1.3.6.1.2.1.25.4.3.1.7"
HR_SW_RUN_PERF_CPU = "1.3.6.1.2.1.25.5.1.1.1"
HR_SW_RUN_PERF_MEM = "1.3.6.1.2.1.25.5.1.1.2"
# Global variables
console = Console()


async def snmp_walk(host: str, community: str, base_oid: str, port: int = 161):
    results = {}
    snmp_engine = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((host, port))
        async for error_indication, error_status, error_index, var_binds in walk_cmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            transport,
            ContextData(),
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if error_indication:
                raise RuntimeError(f"SNMP error: {error_indication}")
            if error_status:
                bad_oid = var_binds[int(error_index) - 1][0] if error_index else "?"
                raise RuntimeError(f"SNMP agent error: {error_status} at {bad_oid}")
            for oid, value in var_binds:
                oid_str = oid.prettyPrint()
                index = oid_str.sprint(".")[-1]
                results[index] = value.prettyPrint()
        return results
    finally:
        snmp_engine.close_dispatcher()


@click.command()
@click.option("-t", "--target", help="NIOS Grid Member")
@click.option("-c", "--community", help="SNMP community string")
async def main(target: str, community: str):
    # Query OIDs for system process and host information
    oper_system = await snmp_walk(target, community, NIOS_OS)
    membername = await snmp_walk(target, community, NIOS_HOSTNAME)
    uptime = await snmp_walk(target, community, MEMBER_UPTIME)
    names = await snmp_walk(target, community, HR_SW_RUN_NAME)
    paths = await snmp_walk(target, community, HR_SW_RUN_PATH)
    params = await snmp_walk(target, community, HR_SW_RUN_PARAMETERS)
    status = await snmp_walk(target, community, HR_SW_RUN_STATUS)
    cpu = await snmp_walk(target, community, HR_SW_RUN_PERF_CPU)
    mem = await snmp_walk(target, community, HR_SW_RUN_PERF_MEM)
    # Convert sysUpTime
    snmp_uptime_ticks = int(uptime["0"]) / 100
    snmp_uptime = datetime.timedelta(seconds=snmp_uptime_ticks)
    all_indexes = sorted(
        set(names) | set(paths) | set(params) | set(status) | set(cpu) | set(mem),
        key=int,
    )
    table = Table(
        Column(header="PID", justify="center", highlight=True, style="white"),
        Column(header="Name", justify="left", style="grey70"),
        Column(header="Process", justify="left", style="grey70"),
        Column(header="Params", justify="left", highlight=True, style="white"),
        Column(header="Status", justify="center", highlight=True),
        Column(header="CPU", justify="center", highlight=True),
        Column(header="Mem(KBytes)", justify="center", highlight=True),
        title=f"{membername["0"]} : {target} Process Table",
        caption=f"OS: {oper_system} Uptime: {snmp_uptime}",
        caption_style="white",
        row_styles=["dim", ""],
    )
    for idx in all_indexes:
        ps_status = status.get(idx, "")
        if ps_status == "1" or ps_status == "2":
            psStatus = "[green]RUNNING"
        elif ps_status == "3":
            psStatus = "[red]NotRunnable"
        else:
            psStatus = f"[yellow]{ps_status}"
        if names.get(idx, "") == "named" or names.get(idx, "") == "dhcpd":
            table.add_row(
                str(idx),
                names.get(idx, ""),
                paths.get(idx, ""),
                params.get(idx, ""),
                psStatus,
                cpu.get(idx, ""),
                mem.get(idx, ""),
                style="hot_pink",
            )
        else:
            table.add_row(
                str(idx),
                names.get(idx, ""),
                paths.get(idx, ""),
                params.get(idx, ""),
                psStatus,
                cpu.get(idx, ""),
                mem.get(idx, ""),
            )
    console.print(table)


if __name__ == "__main__":
    asyncio.run(main())
