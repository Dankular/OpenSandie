"""
Process Tree Builder

Builds hierarchical process trees from guest agent events.
Supports parent-child relationships, process metadata, and timeline views.
"""

from datetime import datetime, timezone
from typing import Optional


class ProcessNode:
    """Represents a single process in the tree."""

    __slots__ = (
        "pid", "ppid", "name", "image", "cmdline",
        "created_at", "terminated_at", "children", "events",
    )

    def __init__(self, pid: int, ppid: int = 0, name: str = "",
                 image: str = "", cmdline: str = "", created_at: str = ""):
        self.pid = pid
        self.ppid = ppid
        self.name = name
        self.image = image
        self.cmdline = cmdline
        self.created_at = created_at
        self.terminated_at: Optional[str] = None
        self.children: list["ProcessNode"] = []
        self.events: list[dict] = []

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "image": self.image,
            "cmdline": self.cmdline,
            "created_at": self.created_at,
            "terminated_at": self.terminated_at,
            "event_count": len(self.events),
            "children": [c.to_dict() for c in self.children],
        }


class ProcessTree:
    """Builds and manages a process tree from event data."""

    def __init__(self):
        self.processes: dict[int, ProcessNode] = {}
        self.root_pids: list[int] = []

    def add_event(self, event: dict):
        """Process a guest agent event and update the tree."""
        event_type = event.get("type", "")
        pid = event.get("pid", 0)

        if event_type == "process_create":
            ppid = event.get("ppid", 0)
            node = ProcessNode(
                pid=pid,
                ppid=ppid,
                name=event.get("process_name", ""),
                image=event.get("image", ""),
                cmdline=event.get("cmdline", ""),
                created_at=event.get("timestamp", datetime.now(timezone.utc).isoformat()),
            )
            self.processes[pid] = node

            # Link to parent
            if ppid in self.processes:
                self.processes[ppid].children.append(node)
            else:
                self.root_pids.append(pid)

        elif event_type == "process_terminate":
            if pid in self.processes:
                self.processes[pid].terminated_at = event.get(
                    "timestamp", datetime.now(timezone.utc).isoformat()
                )

        # Track all events per process
        if pid and pid in self.processes:
            self.processes[pid].events.append(event)

    def get_tree(self) -> list[dict]:
        """Return the full process tree as nested dicts."""
        roots = []
        for pid in self.root_pids:
            if pid in self.processes:
                roots.append(self.processes[pid].to_dict())
        return roots

    def get_flat(self) -> list[dict]:
        """Return all processes as a flat list."""
        return [
            {
                "pid": p.pid,
                "ppid": p.ppid,
                "name": p.name,
                "image": p.image,
                "cmdline": p.cmdline,
                "created_at": p.created_at,
                "terminated_at": p.terminated_at,
                "event_count": len(p.events),
                "child_count": len(p.children),
            }
            for p in self.processes.values()
        ]


# Per-session process trees
_session_trees: dict[str, ProcessTree] = {}


def get_or_create_tree(session_id: str) -> ProcessTree:
    if session_id not in _session_trees:
        _session_trees[session_id] = ProcessTree()
    return _session_trees[session_id]


def process_event(session_id: str, event: dict):
    """Feed an event into the session's process tree."""
    tree = get_or_create_tree(session_id)
    tree.add_event(event)
