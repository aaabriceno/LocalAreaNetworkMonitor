import ctypes
import os
import sys
from typing import Optional

_PR_SET_KEEPCAPS = 8
_PR_SET_NO_NEW_PRIVS = 38
_LINUX_CAPABILITY_VERSION_3 = 0x20080522
_CAP_NET_RAW_BIT = 1 << 13  # CAP_NET_RAW = 13 en <linux/capability.h>


class _CapUserHeader(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint32),
        ("pid", ctypes.c_int),
    ]


class _CapUserData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def check_required_privileges() -> bool:
    """Verifica si el proceso cuenta con privilegios elevados para sockets raw."""
    if sys.platform == "win32":
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    return os.geteuid() == 0


def has_net_raw_capability() -> bool:
    """Detecta si el proceso posee CAP_NET_RAW efectiva en Linux sin ser root."""
    if sys.platform != "linux":
        return False
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    hex_mask = line.split(":", 1)[1].strip()
                    cap_eff = int(hex_mask, 16)
                    return bool(cap_eff & _CAP_NET_RAW_BIT)
    except (OSError, ValueError):
        return False
    return False


def can_capture_raw_packets() -> bool:
    """Retorna True si el proceso es administrador/root o tiene CAP_NET_RAW."""
    return check_required_privileges() or has_net_raw_capability()


def prevent_privilege_escalation() -> bool:
    """Activa PR_SET_NO_NEW_PRIVS en el kernel de Linux.

    A partir de este punto, el kernel prohíbe de forma irrevocable que este proceso
    o cualquiera de sus hilos/hijos adquiera privilegios nuevos (bloquea SUID,
    capabilities nuevas y desactiva exploits tipo ROP que intenten llamar a setuid(0)).
    """
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL("libc.so.6")
        res = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        return res == 0
    except Exception:
        return False


def _restrict_caps_to_net_raw_only() -> bool:
    """Reduce las capabilities del proceso exclusivamente a CAP_NET_RAW (descarta CAP_SETUID, etc.)."""
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL("libc.so.6")
        header = _CapUserHeader(version=_LINUX_CAPABILITY_VERSION_3, pid=0)
        data = (_CapUserData * 2)()
        data[0].effective = _CAP_NET_RAW_BIT
        data[0].permitted = _CAP_NET_RAW_BIT
        data[0].inheritable = 0
        data[1].effective = 0
        data[1].permitted = 0
        data[1].inheritable = 0
        res = libc.capset(ctypes.byref(header), data)
        return res == 0
    except Exception:
        return False


def resolve_unprivileged_user(preferred_user: Optional[str] = None) -> str:
    """Determina el usuario sin privilegios al que bajar tras iniciar con sudo."""
    if preferred_user and preferred_user != "root":
        return preferred_user
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        return sudo_user
    return "nobody"


def drop_privileges(target_user: str) -> None:
    """Baja privilegios de forma irreversible (sin conservar capabilities):

    1. Establece GID/UID (Real, Efectivo y Guardado) al usuario sin privilegios,
       eliminando cualquier residuo de Saved UID = 0.
    2. Activa el cerrojo PR_SET_NO_NEW_PRIVS.
    """
    if sys.platform == "win32":
        return
    import pwd

    user_entrada = pwd.getpwnam(target_user)
    target_uid = user_entrada.pw_uid
    target_gid = user_entrada.pw_gid

    # 1. Cambiar GID (real, efectivo y guardado)
    if hasattr(os, "setresgid"):
        os.setresgid(target_gid, target_gid, target_gid)
    elif hasattr(os, "setgid"):
        os.setgid(target_gid)

    # 2. Cambiar UID (Real, Efectivo y Guardado) -> Destruye Saved UID = 0
    if hasattr(os, "setresuid"):
        os.setresuid(target_uid, target_uid, target_uid)
    else:
        os.setuid(target_uid)

    # 3. Candado definitivo a nivel de kernel
    prevent_privilege_escalation()


def drop_privileges_keep_net_raw(target_user: str) -> bool:
    """Baja de root al usuario destino conservando únicamente CAP_NET_RAW y bloqueando escaladas.

    Debe ejecutarse en modo single-thread al arrancar el proceso para que todos los hilos
    posteriores (sniffer, escáner) hereden UID no-root, sin Saved UID=0, sin CAP_SETUID
    y con PR_SET_NO_NEW_PRIVS activo contra cadenas ROP.
    """
    if sys.platform != "linux":
        return False
    if os.geteuid() != 0:
        return prevent_privilege_escalation()

    import pwd

    user_entry = pwd.getpwnam(target_user)
    target_uid = user_entry.pw_uid
    target_gid = user_entry.pw_gid

    libc = ctypes.CDLL("libc.so.6")
    # Mantener capabilities permitidas al hacer la transición de UID 0 -> target_uid
    if libc.prctl(_PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0:
        raise OSError("No se pudo activar PR_SET_KEEPCAPS")

    if hasattr(os, "setresgid"):
        os.setresgid(target_gid, target_gid, target_gid)
    else:
        os.setgid(target_gid)

    if hasattr(os, "setresuid"):
        os.setresuid(target_uid, target_uid, target_uid)
    else:
        os.setuid(target_uid)

    # Desactivar KEEPCAPS y purgar todas las capabilities excepto CAP_NET_RAW
    libc.prctl(_PR_SET_KEEPCAPS, 0, 0, 0, 0)
    caps_ok = _restrict_caps_to_net_raw_only()
    locked = prevent_privilege_escalation()
    return caps_ok and locked
