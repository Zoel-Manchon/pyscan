"""Render a learned baseline: the communication matrix and the roles it suggests.

Addresses and operation names in the matrix came off the network, and so did
whatever a device said about itself, so every one of them is drawn through
`theme.untrusted`: inert to the terminal, never read as markup.
"""

from __future__ import annotations

from collections.abc import Mapping

from rich.console import Console

from pyscan.adapters.output import theme
from pyscan.domain.inventory import Asset, Role
from pyscan.domain.learned_baseline import Matrix, Suggestion

MAX_NAMES = 3  # operation names per edge; the rest are counted


class BaselineTableSink:
    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    def emit(self, matrix: Matrix, suggestion: Suggestion, assets: Mapping[str, Asset] | None = None) -> None:
        edges = len(matrix.edges)
        self._console.print(
            theme.heading("Communication matrix", f"{edges} {'edge' if edges == 1 else 'edges'} "
                                                  f"from {matrix.packets} OT packets")
        )
        table = theme.data_table()
        table.add_column("Source", no_wrap=True)
        table.add_column("Destination", no_wrap=True)
        table.add_column("Protocol", no_wrap=True, style=theme.ACCENT)
        table.add_column("Operation", no_wrap=True)
        table.add_column("Packets", justify="right", style=theme.MUTED)
        table.add_column("Seen as", overflow="fold")
        for edge, stats in sorted(matrix.edges.items()):
            names = ", ".join(stats.names[:MAX_NAMES])
            if len(stats.names) > MAX_NAMES:
                names += f" (+{len(stats.names) - MAX_NAMES} more)"
            table.add_row(
                theme.untrusted(edge.src),
                theme.untrusted(edge.dst),
                edge.protocol,
                edge.op.value,
                str(stats.count),
                theme.untrusted(names, theme.MUTED),
            )
        self._console.print(table)

        self._console.print()
        self._console.print(theme.heading("Suggested roles", "from what each address did, not from its name"))
        roles = theme.data_table()
        roles.add_column("Address", no_wrap=True)
        roles.add_column("Role", no_wrap=True)
        roles.add_column("Device", overflow="fold")
        roles.add_column("Evidence", style=theme.MUTED)
        groups = (
            (Role.HMI, suggestion.hmi),
            (Role.ENGINEERING, suggestion.engineering),
            (Role.PLC, suggestion.plcs),
        )
        for role, addresses in groups:
            for address in addresses:
                roles.add_row(
                    theme.untrusted(address),
                    role.value,
                    theme.untrusted(_device((assets or {}).get(address))),
                    theme.untrusted(suggestion.evidence.get(address, "")),
                )
        self._console.print(roles)
        if suggestion.others:
            line = ", ".join(suggestion.others)
            self._console.print(theme.untrusted(f"Also sent requests: {line}", theme.MUTED))


def _device(asset: Asset | None) -> str:
    if asset is None:
        return ""
    parts = [asset.vendor or ""]
    if asset.identity is not None:
        label = asset.identity.label
        if label and label != asset.vendor:
            parts = [label]
        if asset.identity.firmware:
            parts.append(asset.identity.firmware)
    return " ".join(part for part in parts if part)
