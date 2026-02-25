"""
VM Pool Manager

Manages a pool of pre-warmed VM snapshots for faster analysis startup.
Supports concurrent sessions with per-session CoW overlays.
"""

import asyncio
import json
import logging
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

logger = logging.getLogger("vm-pool")

IMAGES_PATH = Path(os.environ.get("IMAGES_PATH", "/opt/sandbox/images"))
SNAPSHOTS_PATH = Path(os.environ.get("SNAPSHOTS_PATH", "/opt/sandbox/snapshots"))
MAX_CONCURRENT_VMS = int(os.environ.get("MAX_CONCURRENT_VMS", "4"))


class VMState(str, Enum):
    IDLE = "idle"
    BOOTING = "booting"
    READY = "ready"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


@dataclass
class VMInstance:
    vm_id: str
    session_id: Optional[str] = None
    state: VMState = VMState.IDLE
    os_image: str = "windows10.qcow2"
    overlay_path: Optional[str] = None
    vnc_port: int = 5900
    qmp_port: int = 4444
    serial_port: int = 4567
    ram_mb: int = 4096
    cpus: int = 2
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_at: Optional[str] = None
    pid: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "vm_id": self.vm_id,
            "session_id": self.session_id,
            "state": self.state.value,
            "os_image": self.os_image,
            "vnc_port": self.vnc_port,
            "ram_mb": self.ram_mb,
            "cpus": self.cpus,
            "created_at": self.created_at,
            "started_at": self.started_at,
        }


class VMPool:
    """Manages a pool of QEMU VM instances."""

    def __init__(self):
        self.instances: dict[str, VMInstance] = {}
        self._lock = asyncio.Lock()
        self._next_vnc_offset = 0

    @property
    def active_count(self) -> int:
        return sum(
            1 for vm in self.instances.values()
            if vm.state in (VMState.BOOTING, VMState.READY, VMState.RUNNING)
        )

    @property
    def available_count(self) -> int:
        return sum(1 for vm in self.instances.values() if vm.state == VMState.READY)

    def list_vms(self) -> list[dict]:
        return [vm.to_dict() for vm in self.instances.values()]

    def list_images(self) -> list[dict]:
        """List available OS images."""
        images = []
        if IMAGES_PATH.exists():
            for f in IMAGES_PATH.glob("*.qcow2"):
                stat = f.stat()
                images.append({
                    "name": f.name,
                    "size_bytes": stat.st_size,
                    "size_human": f"{stat.st_size / (1024**3):.1f} GB",
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                })
        return images

    async def create_overlay(self, vm_id: str, base_image: str) -> str:
        """Create a CoW overlay for a VM instance."""
        base_path = IMAGES_PATH / base_image
        if not base_path.exists():
            raise FileNotFoundError(f"Base image not found: {base_image}")

        overlay_path = SNAPSHOTS_PATH / f"overlay-{vm_id}.qcow2"
        SNAPSHOTS_PATH.mkdir(parents=True, exist_ok=True)

        proc = await asyncio.create_subprocess_exec(
            "qemu-img", "create", "-f", "qcow2",
            "-b", str(base_path), "-F", "qcow2",
            str(overlay_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.wait()

        if proc.returncode != 0:
            stderr = await proc.stderr.read()
            raise RuntimeError(f"Failed to create overlay: {stderr.decode()}")

        return str(overlay_path)

    async def allocate_vm(self, session_id: str, os_image: str = "windows10.qcow2",
                          ram_mb: int = 4096, cpus: int = 2) -> VMInstance:
        """Allocate a VM for a session, either from the pool or by creating a new one."""
        async with self._lock:
            if self.active_count >= MAX_CONCURRENT_VMS:
                raise RuntimeError(
                    f"VM pool exhausted ({self.active_count}/{MAX_CONCURRENT_VMS} active)"
                )

            # Try to find a pre-warmed idle VM with matching OS
            for vm in self.instances.values():
                if vm.state == VMState.READY and vm.os_image == os_image and not vm.session_id:
                    vm.session_id = session_id
                    vm.state = VMState.RUNNING
                    vm.started_at = datetime.now(timezone.utc).isoformat()
                    logger.info(f"Allocated pre-warmed VM {vm.vm_id} for session {session_id}")
                    return vm

            # Create a new VM
            vm_id = f"vm-{session_id}"
            self._next_vnc_offset += 1
            vnc_port = 5900 + self._next_vnc_offset

            overlay_path = await self.create_overlay(vm_id, os_image)

            vm = VMInstance(
                vm_id=vm_id,
                session_id=session_id,
                state=VMState.BOOTING,
                os_image=os_image,
                overlay_path=overlay_path,
                vnc_port=vnc_port,
                ram_mb=ram_mb,
                cpus=cpus,
            )
            self.instances[vm_id] = vm
            logger.info(f"Created new VM {vm_id} for session {session_id}")
            return vm

    async def release_vm(self, vm_id: str, cleanup: bool = True):
        """Release a VM back to the pool or destroy it."""
        async with self._lock:
            vm = self.instances.get(vm_id)
            if not vm:
                return

            vm.state = VMState.STOPPING
            vm.session_id = None

            if cleanup and vm.overlay_path:
                overlay = Path(vm.overlay_path)
                if overlay.exists():
                    overlay.unlink()

            del self.instances[vm_id]
            logger.info(f"Released VM {vm_id}")

    async def prewarm(self, count: int = 1, os_image: str = "windows10.qcow2"):
        """Pre-warm VMs by creating overlays in advance."""
        for i in range(count):
            if self.active_count >= MAX_CONCURRENT_VMS:
                break
            vm_id = f"prewarm-{i}-{int(datetime.now(timezone.utc).timestamp())}"
            self._next_vnc_offset += 1
            try:
                overlay_path = await self.create_overlay(vm_id, os_image)
                vm = VMInstance(
                    vm_id=vm_id,
                    state=VMState.READY,
                    os_image=os_image,
                    overlay_path=overlay_path,
                    vnc_port=5900 + self._next_vnc_offset,
                )
                self.instances[vm_id] = vm
                logger.info(f"Pre-warmed VM {vm_id}")
            except Exception as e:
                logger.error(f"Failed to pre-warm VM: {e}")

    def get_pool_status(self) -> dict:
        return {
            "max_vms": MAX_CONCURRENT_VMS,
            "active": self.active_count,
            "available": self.available_count,
            "total": len(self.instances),
            "instances": self.list_vms(),
        }


# Singleton pool instance
vm_pool = VMPool()
