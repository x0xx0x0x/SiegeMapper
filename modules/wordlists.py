"""
modules/wordlists.py
====================
Módulo de configuración y descubrimiento de wordlists.

Fuente de verdad única para todas las rutas de SecLists y fallbacks.
Es importado por web_recon.py y arsenal.py.

Orden de prioridad de búsqueda:
  1. ~/seclists/          (instalación del usuario — confirmada)
  2. /usr/share/seclists/ (apt install seclists en Kali/Parrot)
  3. arsenal/global/SecLists/ (clonado vía UI del Arsenal)
  4. /usr/share/dirb/wordlists/ (fallback garantizado)
"""

import os
from pathlib import Path

# ── Raíces de SecLists en orden de prioridad ──────────────────────────────────
HOME_DIR   = Path.home()
BASE_DIR   = Path(__file__).parent.parent

SECLISTS_ROOTS = [
    HOME_DIR / "seclists",                          # ~/seclists/  ← CONFIRMADO
    Path("/usr/share/seclists"),                    # apt install seclists
    BASE_DIR / "arsenal" / "global" / "SecLists",  # clonado vía Arsenal UI
    BASE_DIR / "arsenal" / "global" / "seclists",  # variante lowercase
]

DIRB_ROOT = Path("/usr/share/dirb/wordlists")


def get_seclists_root() -> Path | None:
    """
    Retorna la primera raíz de SecLists que existe en el sistema.
    Retorna None si ninguna está disponible.
    """
    for root in SECLISTS_ROOTS:
        if root.exists() and root.is_dir():
            return root
    return None


def is_seclists_available() -> bool:
    return get_seclists_root() is not None


# ── Catálogo de wordlists curadas por tipo de escaneo ────────────────────────
#
# Cada entrada:
#   "label"       → texto mostrado en la UI
#   "rel_path"    → ruta relativa a la raíz de SecLists
#   "fallback"    → ruta absoluta si SecLists no está disponible
#   "description" → tooltip en la UI
#   "tags"        → para filtrar en el selector

WORDLIST_CATALOG = {

    # ── Directorios / Rutas web ────────────────────────────────────────────
    "dir": [
        {
            "label":       "common.txt  [SecLists · ~4,700 entradas]",
            "rel_path":    "Discovery/Web-Content/common.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": "Lista común de directorios y archivos. Equilibrio velocidad/cobertura.",
            "tags":        ["dir", "fast"],
        },
        {
            "label":       "raft-medium-directories.txt  [SecLists · ~30k entradas]",
            "rel_path":    "Discovery/Web-Content/raft-medium-directories.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Lista RAFT media de directorios. Buena cobertura para CTF/pentest.",
            "tags":        ["dir", "medium"],
        },
        {
            "label":       "raft-large-directories.txt  [SecLists · ~56k entradas]",
            "rel_path":    "Discovery/Web-Content/raft-large-directories.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Lista RAFT grande. Cobertura máxima, más lenta.",
            "tags":        ["dir", "large"],
        },
        {
            "label":       "big.txt  [SecLists · ~20k entradas]",
            "rel_path":    "Discovery/Web-Content/big.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Clásica lista grande de directorios.",
            "tags":        ["dir", "medium"],
        },
        {
            "label":       "quickhits.txt  [SecLists · archivos sensibles]",
            "rel_path":    "Discovery/Web-Content/quickhits.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": "Archivos críticos: .env, .git, backup, config. Muy rápido.",
            "tags":        ["dir", "fast", "sensitive"],
        },
        {
            "label":       "combined_directories.txt  [SecLists · ~215k entradas]",
            "rel_path":    "Discovery/Web-Content/combined_directories.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Lista combinada masiva. Máxima cobertura, muy lenta.",
            "tags":        ["dir", "large"],
        },
        {
            "label":       "DirBuster-medium.txt  [SecLists · ~220k entradas]",
            "rel_path":    "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Lista DirBuster medio. Referencia histórica de pentesting.",
            "tags":        ["dir", "large"],
        },
        {
            "label":       "API endpoints  [SecLists · common-api-endpoints]",
            "rel_path":    "Discovery/Web-Content/common-api-endpoints-mazen160.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": "Endpoints de API REST comunes. Ideal para aplicaciones JSON.",
            "tags":        ["dir", "api"],
        },
    ],

    # ── Archivos específicos ───────────────────────────────────────────────
    "file": [
        {
            "label":       "raft-medium-files.txt  [SecLists · ~17k entradas]",
            "rel_path":    "Discovery/Web-Content/raft-medium-files.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": "Lista RAFT de archivos. Incluye extensiones variadas.",
            "tags":        ["file", "medium"],
        },
        {
            "label":       "raft-large-files.txt  [SecLists · ~37k entradas]",
            "rel_path":    "Discovery/Web-Content/raft-large-files.txt",
            "fallback":    str(DIRB_ROOT / "big.txt"),
            "description": "Lista RAFT grande de archivos.",
            "tags":        ["file", "large"],
        },
        {
            "label":       "Common-DB-Backups.txt  [SecLists]",
            "rel_path":    "Discovery/Web-Content/Common-DB-Backups.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": "Backups de bases de datos expuestos (.sql, .bak, .dump).",
            "tags":        ["file", "sensitive"],
        },
        {
            "label":       "versioning_metafiles.txt  [SecLists]",
            "rel_path":    "Discovery/Web-Content/versioning_metafiles.txt",
            "fallback":    str(DIRB_ROOT / "common.txt"),
            "description": ".git, .svn, .hg y otros metadatos de versioning expuestos.",
            "tags":        ["file", "sensitive"],
        },
    ],

    # ── Subdominios (DNS) ──────────────────────────────────────────────────
    "subdomain": [
        {
            "label":       "subdomains-top1million-5000.txt  [SecLists]",
            "rel_path":    "Discovery/DNS/subdomains-top1million-5000.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "Top 5,000 subdominios. Rápido, ideal para reconocimiento inicial.",
            "tags":        ["dns", "fast"],
        },
        {
            "label":       "subdomains-top1million-20000.txt  [SecLists]",
            "rel_path":    "Discovery/DNS/subdomains-top1million-20000.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "Top 20,000 subdominios. Balance velocidad/cobertura.",
            "tags":        ["dns", "medium"],
        },
        {
            "label":       "subdomains-top1million-110000.txt  [SecLists]",
            "rel_path":    "Discovery/DNS/subdomains-top1million-110000.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "Top 110,000 subdominios. Cobertura alta.",
            "tags":        ["dns", "large"],
        },
        {
            "label":       "combined_subdomains.txt  [SecLists]",
            "rel_path":    "Discovery/DNS/combined_subdomains.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "Lista combinada masiva de subdominios.",
            "tags":        ["dns", "large"],
        },
        {
            "label":       "deepmagic.com-prefixes-top500.txt  [SecLists]",
            "rel_path":    "Discovery/DNS/deepmagic.com-prefixes-top500.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "Top 500 prefijos de subdominio más comunes.",
            "tags":        ["dns", "fast"],
        },
    ],

    # ── VHosts ────────────────────────────────────────────────────────────
    "vhost": [
        {
            "label":       "subdomains-top1million-5000.txt  [SecLists · VHost]",
            "rel_path":    "Discovery/DNS/subdomains-top1million-5000.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "VHost bruteforce con top 5k. Para inyectar en cabecera Host:",
            "tags":        ["vhost", "fast"],
        },
        {
            "label":       "subdomains-top1million-20000.txt  [SecLists · VHost]",
            "rel_path":    "Discovery/DNS/subdomains-top1million-20000.txt",
            "fallback":    str(DIRB_ROOT / "others/names.txt"),
            "description": "VHost bruteforce con top 20k.",
            "tags":        ["vhost", "medium"],
        },
    ],

    # ── Fuzzing / Payloads ─────────────────────────────────────────────────
    "fuzzing": [
        {
            "label":       "XSS/XSS-Jhaddix.txt  [SecLists]",
            "rel_path":    "Fuzzing/XSS/XSS-Jhaddix.txt",
            "fallback":    None,
            "description": "Payloads XSS de Jhaddix. Para fuzzing de parámetros.",
            "tags":        ["xss", "fuzzing"],
        },
        {
            "label":       "LFI/LFI-Jhaddix.txt  [SecLists]",
            "rel_path":    "Fuzzing/LFI/LFI-Jhaddix.txt",
            "fallback":    None,
            "description": "Payloads de Local File Inclusion.",
            "tags":        ["lfi", "fuzzing"],
        },
        {
            "label":       "big-list-of-naughty-strings.txt  [SecLists]",
            "rel_path":    "Fuzzing/big-list-of-naughty-strings.txt",
            "fallback":    None,
            "description": "Strings maliciosos para encontrar crashes y comportamientos inesperados.",
            "tags":        ["fuzzing", "stress"],
        },
    ],
}


def resolve_wordlist_path(rel_path: str, fallback: str | None = None) -> str | None:
    """
    Resuelve una ruta relativa de SecLists a una ruta absoluta real.

    Busca primero en la raíz de SecLists disponible.
    Si no existe, usa el fallback.
    Si tampoco existe, retorna None.

    Args:
        rel_path: Ruta relativa dentro de SecLists (ej: "Discovery/Web-Content/common.txt")
        fallback: Ruta absoluta alternativa si SecLists no está disponible.

    Returns:
        Ruta absoluta como string, o None si no se encontró ninguna.
    """
    root = get_seclists_root()
    if root:
        candidate = root / rel_path
        if candidate.exists():
            return str(candidate)

    if fallback and Path(fallback).exists():
        return fallback

    return None


def get_wordlists_for_type(enum_type: str) -> list[dict]:
    """
    Retorna la lista de wordlists disponibles para un tipo de enumeración,
    resolviendo las rutas y filtrando las que no existen en el sistema.

    Args:
        enum_type: "dir" | "file" | "subdomain" | "vhost" | "fuzzing"

    Returns:
        Lista de dicts con: label, path (absoluta), description, tags
        Sólo incluye wordlists cuya ruta existe en el sistema.
    """
    catalog = WORDLIST_CATALOG.get(enum_type, [])
    available = []

    for entry in catalog:
        resolved = resolve_wordlist_path(entry["rel_path"], entry.get("fallback"))
        if resolved:
            size_kb = _get_size_kb(resolved)
            line_count = _count_lines_fast(resolved)
            available.append({
                "label":       entry["label"],
                "path":        resolved,
                "description": entry["description"],
                "tags":        entry["tags"],
                "size_kb":     size_kb,
                "line_count":  line_count,
            })

    return available


def get_all_available_wordlists() -> dict[str, list[dict]]:
    """
    Retorna el catálogo completo con todas las wordlists disponibles,
    agrupadas por tipo. Para usar en el módulo Arsenal.
    """
    return {
        enum_type: get_wordlists_for_type(enum_type)
        for enum_type in WORDLIST_CATALOG.keys()
    }


def _get_size_kb(path: str) -> float:
    """Retorna el tamaño de un archivo en KB."""
    try:
        return round(Path(path).stat().st_size / 1024, 1)
    except Exception:
        return 0.0


def _count_lines_fast(path: str) -> int:
    """Cuenta líneas de un archivo eficientemente (sin cargarlo completo)."""
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


# ── Registro en DB (se llama desde Arsenal y al arrancar) ────────────────────

def sync_seclists_to_db() -> bool:
    """
    Registra la instalación local de SecLists en la tabla arsenal_repos.
    Idempotente — actualiza si ya existe.

    Returns:
        True si se registró correctamente.
    """
    import sys
    sys.path.insert(0, str(BASE_DIR))
    from database import get_connection

    root = get_seclists_root()
    if not root:
        return False

    # Contar archivos .txt
    txt_files = list(root.rglob("*.txt"))
    total_files = len(txt_files)

    # Tamaño total en MB
    try:
        total_bytes = sum(f.stat().st_size for f in txt_files if f.exists())
        size_mb = round(total_bytes / (1024 * 1024), 1)
    except Exception:
        size_mb = 0.0

    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO arsenal_repos (name, repo_url, local_path, description,
                                       last_synced, sync_status, total_files, size_mb)
            VALUES ('SecLists',
                    'https://github.com/danielmiessler/SecLists',
                    ?,
                    'The Premier Security Testing Resource — wordlists for all attack types',
                    strftime('%Y-%m-%dT%H:%M:%S','now'),
                    'synced',
                    ?,
                    ?)
            ON CONFLICT(name) DO UPDATE SET
                local_path  = excluded.local_path,
                last_synced = excluded.last_synced,
                sync_status = 'synced',
                total_files = excluded.total_files,
                size_mb     = excluded.size_mb
        """, (str(root), total_files, size_mb))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        return False


# ── Entry point de diagnóstico ────────────────────────────────────────────────

if __name__ == "__main__":
    root = get_seclists_root()
    print(f"[*] SecLists root: {root}")
    print(f"[*] Disponible: {is_seclists_available()}")
    print()

    for etype in WORDLIST_CATALOG:
        wls = get_wordlists_for_type(etype)
        print(f"[+] Tipo '{etype}': {len(wls)} wordlists disponibles")
        for w in wls:
            print(f"    {w['label']}")
            print(f"      → {w['path']}")
            print(f"      → {w['line_count']:,} líneas · {w['size_kb']} KB")
    print()
    ok = sync_seclists_to_db()
    print(f"[+] Registro en DB: {'OK' if ok else 'FALLO'}")
