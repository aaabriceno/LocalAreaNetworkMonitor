import ctypes
import os
import sys

_PR_SET_NO_NEW_PRIVS = 38

def check_required_privileges() -> bool:
    """"Verificamos si el proceso cuenta con privilegios elevados para sockets raw"""
    if sys.platform == "win32":
        import ctypes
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
                    # CAP_NET_RAW es el bit 13 según <linux/capability.h>
                    return bool(cap_eff & (1 << 13))
    except (OSError, ValueError):
        return False
    return False


def can_capture_raw_packets() -> bool:
    """Retorna True si el proceso es administrador/root o tiene CAP_NET_RAW."""
    return check_required_privileges() or has_net_raw_capability()

def prevent_privilege_escalation() -> bool:
    """ Activa PR_SET_NO_NEW_PRIVS en el kernel de Linux
    
        A partir de este punto, el kernel prohibe de forma irrevocable que este proceso o cuaquiera
        de sus hilos / hijos adquiera privilegios nuevos (bloques SUID, capabilities y desactiva exploits
        tipo ROP que intente llamar a setuid(0))
    """
    if sys.platform != "linux":
        return False
    try:
        libc = ctypes.CDLL("libc.so.6")
        res = libc.prctl(_PR_SET_NO_NEW_PRIVS,1,0,0,0)
        return res == 0
    except Exception:
        return False

def drop_privileges(target_user: str) -> None:
    """Baja privilegios de forma irreversible:
    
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

    #1. Cambiar GID (real, efectivo y guardado)
    if (hasattr(os, "setresgid")):
        os.setresgid(target_gid,target_gid,target_gid)
    elif (hasattr(os,"setgid")):
        os.setgid(target_gid)


    # 2. Cambiar UID (Real, Efectivo y Guardado) -> Destruye Saved UID = 0
    if hasattr(os, "setresuid"):
        os.setresuid(target_uid, target_uid, target_uid)
    else:
        os.setuid(target_uid)


    # 3. Candado definitivo a nivel de kernel
    prevent_privilege_escalation()
