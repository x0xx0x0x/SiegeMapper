"""
siege_mapper/database.py
========================
Módulo central de base de datos para Siege Mapper.

Responsabilidades:
  - Crear/conectar a siege_mapper.db (SQLite)
  - Definir el schema relacional completo
  - Proveer funciones helper (get_connection, init_db, get_summary_stats)

Todas las tablas usan INTEGER PRIMARY KEY AUTOINCREMENT como PK sintética.
Las FKs están activadas vía PRAGMA foreign_keys = ON en cada conexión.
"""

import sqlite3
import os
import logging
from pathlib import Path
from datetime import datetime

# ─── Configuración ───────────────────────────────────────────────────────────

BASE_DIR    = Path(__file__).parent.resolve()
DB_PATH     = BASE_DIR / "data" / "siege_mapper.db"
LOG_PATH    = BASE_DIR / "data" / "siege_mapper.log"

# Asegurar que el directorio de datos exista
(BASE_DIR / "data").mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=str(LOG_PATH),
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ─── Conexión ─────────────────────────────────────────────────────────────────

def get_connection() -> sqlite3.Connection:
    """
    Retorna una conexión a la DB con:
      - row_factory = sqlite3.Row  (acceso por nombre de columna)
      - foreign_keys = ON
      - journal_mode = WAL         (evita bloqueos con Streamlit multi-thread)
      - timeout = 10s
    """
    conn = sqlite3.connect(
        str(DB_PATH),
        timeout=10,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


# ─── DDL – Schema Completo ────────────────────────────────────────────────────

# Tabla: engagements
SQL_CREATE_ENGAGEMENTS = """
CREATE TABLE IF NOT EXISTS engagements (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    target      TEXT    NOT NULL,
    scope_notes TEXT    DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'active'
                CHECK(status IN ('active','completed','paused')),
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    updated_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now'))
);
"""

# Tabla: hosts
SQL_CREATE_HOSTS = """
CREATE TABLE IF NOT EXISTS hosts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    ip_address      TEXT    NOT NULL,
    hostname        TEXT    DEFAULT '',
    mac_address     TEXT    DEFAULT '',
    os_family       TEXT    DEFAULT 'Unknown',
    os_detail       TEXT    DEFAULT '',
    os_accuracy     INTEGER DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT 'up'
                    CHECK(status IN ('up','down','filtered')),
    last_seen       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    scan_profile    TEXT    DEFAULT '',
    notes           TEXT    DEFAULT '',
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    UNIQUE(engagement_id, ip_address)
);
"""

# Tabla: ports
SQL_CREATE_PORTS = """
CREATE TABLE IF NOT EXISTS ports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port_number     INTEGER NOT NULL CHECK(port_number BETWEEN 1 AND 65535),
    protocol        TEXT    NOT NULL DEFAULT 'tcp'
                    CHECK(protocol IN ('tcp','udp','sctp')),
    state           TEXT    NOT NULL DEFAULT 'open'
                    CHECK(state IN ('open','closed','filtered','open|filtered')),
    service_name    TEXT    DEFAULT '',
    service_product TEXT    DEFAULT '',
    service_version TEXT    DEFAULT '',
    service_extra   TEXT    DEFAULT '',
    banner          TEXT    DEFAULT '',
    tunnel          TEXT    DEFAULT '',
    script_output   TEXT    DEFAULT '',
    last_scanned    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    notes           TEXT    DEFAULT '',
    UNIQUE(host_id, port_number, protocol)
);
"""

# Tabla: vulnerabilities
SQL_CREATE_VULNERABILITIES = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id     INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    cve_id      TEXT    DEFAULT '',
    title       TEXT    NOT NULL,
    description TEXT    DEFAULT '',
    cvss_score  REAL    DEFAULT 0.0 CHECK(cvss_score BETWEEN 0.0 AND 10.0),
    severity    TEXT    NOT NULL DEFAULT 'info'
                CHECK(severity IN ('critical','high','medium','low','info')),
    ref_urls    TEXT    DEFAULT '',
    source      TEXT    DEFAULT 'manual'
                CHECK(source IN ('nse','manual','external')),
    confirmed   INTEGER DEFAULT 0 CHECK(confirmed IN (0,1)),
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now'))
);
"""

# Tabla: web_enum
SQL_CREATE_WEB_ENUM = """
CREATE TABLE IF NOT EXISTS web_enum (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port_id         INTEGER REFERENCES ports(id) ON DELETE SET NULL,
    enum_type       TEXT    NOT NULL DEFAULT 'dir'
                    CHECK(enum_type IN ('dir','subdomain','vhost','file')),
    url             TEXT    NOT NULL,
    path            TEXT    NOT NULL DEFAULT '/',
    http_status     INTEGER DEFAULT 0,
    response_size   INTEGER DEFAULT 0,
    redirect_url    TEXT    DEFAULT '',
    words           INTEGER DEFAULT 0,
    lines           INTEGER DEFAULT 0,
    tool_used       TEXT    DEFAULT 'ffuf'
                    CHECK(tool_used IN ('ffuf','gobuster','dirsearch','manual')),
    wordlist_used   TEXT    DEFAULT '',
    scan_id         TEXT    DEFAULT '',
    discovered_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    notes           TEXT    DEFAULT ''
);
"""

# Tabla: scans
SQL_CREATE_SCANS = """
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    scan_uuid       TEXT    NOT NULL UNIQUE,
    tool            TEXT    NOT NULL,
    profile         TEXT    DEFAULT '',
    target          TEXT    NOT NULL,
    command_run     TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'running'
                    CHECK(status IN ('running','completed','failed','cancelled')),
    hosts_found     INTEGER DEFAULT 0,
    ports_found     INTEGER DEFAULT 0,
    findings_count  INTEGER DEFAULT 0,
    output_file     TEXT    DEFAULT '',
    error_message   TEXT    DEFAULT '',
    started_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    finished_at     TEXT    DEFAULT NULL,
    duration_secs   INTEGER DEFAULT 0
);
"""

# Tabla: arsenal_repos
SQL_CREATE_ARSENAL_REPOS = """
CREATE TABLE IF NOT EXISTS arsenal_repos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    repo_url    TEXT    NOT NULL,
    local_path  TEXT    NOT NULL,
    description TEXT    DEFAULT '',
    last_synced TEXT    DEFAULT NULL,
    sync_status TEXT    NOT NULL DEFAULT 'pending'
                CHECK(sync_status IN ('pending','synced','failed','partial')),
    total_files INTEGER DEFAULT 0,
    size_mb     REAL    DEFAULT 0.0
);
"""

# Tabla: notes
SQL_CREATE_NOTES = """
CREATE TABLE IF NOT EXISTS notes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    entity_type     TEXT    NOT NULL DEFAULT 'engagement'
                    CHECK(entity_type IN ('engagement','host','port','vuln','web')),
    entity_id       INTEGER DEFAULT NULL,
    title           TEXT    NOT NULL DEFAULT 'Nota sin titulo',
    content         TEXT    NOT NULL DEFAULT '',
    tags            TEXT    DEFAULT '',
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now')),
    updated_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S','now'))
);
"""

# ─── Índices para Performance ─────────────────────────────────────────────────

SQL_CREATE_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_hosts_engagement   ON hosts(engagement_id);",
    "CREATE INDEX IF NOT EXISTS idx_hosts_ip           ON hosts(ip_address);",
    "CREATE INDEX IF NOT EXISTS idx_hosts_status       ON hosts(status);",
    "CREATE INDEX IF NOT EXISTS idx_ports_host         ON ports(host_id);",
    "CREATE INDEX IF NOT EXISTS idx_ports_state        ON ports(state);",
    "CREATE INDEX IF NOT EXISTS idx_ports_service      ON ports(service_name);",
    "CREATE INDEX IF NOT EXISTS idx_ports_number       ON ports(port_number);",
    "CREATE INDEX IF NOT EXISTS idx_vulns_port         ON vulnerabilities(port_id);",
    "CREATE INDEX IF NOT EXISTS idx_vulns_severity     ON vulnerabilities(severity);",
    "CREATE INDEX IF NOT EXISTS idx_vulns_cve          ON vulnerabilities(cve_id);",
    "CREATE INDEX IF NOT EXISTS idx_web_host           ON web_enum(host_id);",
    "CREATE INDEX IF NOT EXISTS idx_web_status         ON web_enum(http_status);",
    "CREATE INDEX IF NOT EXISTS idx_web_type           ON web_enum(enum_type);",
    "CREATE INDEX IF NOT EXISTS idx_scans_engagement   ON scans(engagement_id);",
    "CREATE INDEX IF NOT EXISTS idx_scans_uuid         ON scans(scan_uuid);",
    "CREATE INDEX IF NOT EXISTS idx_scans_status       ON scans(status);",
    "CREATE INDEX IF NOT EXISTS idx_notes_engagement   ON notes(engagement_id);",
    "CREATE INDEX IF NOT EXISTS idx_notes_entity       ON notes(entity_type, entity_id);",
]

# ─── Triggers de auditoría ────────────────────────────────────────────────────

SQL_CREATE_TRIGGERS = [
    """
    CREATE TRIGGER IF NOT EXISTS trg_engagements_updated
    AFTER UPDATE ON engagements
    BEGIN
        UPDATE engagements
        SET updated_at = strftime('%Y-%m-%dT%H:%M:%S','now')
        WHERE id = NEW.id;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_notes_updated
    AFTER UPDATE ON notes
    BEGIN
        UPDATE notes
        SET updated_at = strftime('%Y-%m-%dT%H:%M:%S','now')
        WHERE id = NEW.id;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_hosts_last_seen
    AFTER UPDATE ON hosts
    BEGIN
        UPDATE hosts
        SET last_seen = strftime('%Y-%m-%dT%H:%M:%S','now')
        WHERE id = NEW.id;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_ports_last_scanned
    AFTER UPDATE ON ports
    BEGIN
        UPDATE ports
        SET last_scanned = strftime('%Y-%m-%dT%H:%M:%S','now')
        WHERE id = NEW.id;
    END;
    """,
]


# ─── Función principal de inicialización ─────────────────────────────────────

def init_db() -> bool:
    """
    Crea todas las tablas, índices y triggers si no existen.
    Idempotente: seguro de llamar múltiples veces.

    Returns:
        True si se inicializó correctamente, False en caso de error.
    """
    logger.info(f"Inicializando DB en: {DB_PATH}")

    ddl_statements = [
        ("engagements",      SQL_CREATE_ENGAGEMENTS),
        ("hosts",            SQL_CREATE_HOSTS),
        ("ports",            SQL_CREATE_PORTS),
        ("vulnerabilities",  SQL_CREATE_VULNERABILITIES),
        ("web_enum",         SQL_CREATE_WEB_ENUM),
        ("scans",            SQL_CREATE_SCANS),
        ("arsenal_repos",    SQL_CREATE_ARSENAL_REPOS),
        ("notes",            SQL_CREATE_NOTES),
    ]

    try:
        conn = get_connection()
        with conn:
            for table_name, sql in ddl_statements:
                conn.execute(sql)
                logger.info(f"  Tabla '{table_name}' verificada.")

            for idx_sql in SQL_CREATE_INDEXES:
                conn.execute(idx_sql)
            logger.info(f"  {len(SQL_CREATE_INDEXES)} indices verificados.")

            for trg_sql in SQL_CREATE_TRIGGERS:
                conn.execute(trg_sql)
            logger.info(f"  {len(SQL_CREATE_TRIGGERS)} triggers verificados.")

        conn.close()
        logger.info("DB inicializada correctamente.")
        return True

    except sqlite3.Error as e:
        logger.error(f"Error SQLite durante init_db: {e}")
        return False
    except Exception as e:
        logger.error(f"Error inesperado durante init_db: {e}")
        return False


# ─── Helpers de consulta ──────────────────────────────────────────────────────

def get_summary_stats(engagement_id=None) -> dict:
    """
    Retorna estadísticas globales o por engagement para el Dashboard.
    """
    try:
        conn = get_connection()
        cur  = conn.cursor()

        where_host = "WHERE h.engagement_id = ?" if engagement_id else ""
        params_host = (engagement_id,) if engagement_id else ()
        where_eng = "WHERE engagement_id = ?" if engagement_id else ""
        params_eng = (engagement_id,) if engagement_id else ()

        cur.execute(f"SELECT COUNT(*) FROM hosts h {where_host}", params_host)
        total_hosts = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM ports p JOIN hosts h ON h.id = p.host_id {where_host}",
            params_host
        )
        total_ports = cur.fetchone()[0]

        and_or = "AND" if where_host else "WHERE"
        cur.execute(
            f"SELECT COUNT(*) FROM ports p JOIN hosts h ON h.id = p.host_id {where_host} {and_or} p.state = 'open'",
            params_host
        )
        open_ports = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM ports p JOIN hosts h ON h.id = p.host_id {where_host} {and_or} p.port_number IN (80,443,8080,8443,8000,3000) AND p.state = 'open'",
            params_host
        )
        web_ports = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM vulnerabilities v JOIN ports p ON p.id = v.port_id JOIN hosts h ON h.id = p.host_id {where_host}",
            params_host
        )
        total_vulns = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM vulnerabilities v JOIN ports p ON p.id = v.port_id JOIN hosts h ON h.id = p.host_id {where_host} {and_or} v.severity = 'critical'",
            params_host
        )
        critical_vulns = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM vulnerabilities v JOIN ports p ON p.id = v.port_id JOIN hosts h ON h.id = p.host_id {where_host} {and_or} v.severity = 'high'",
            params_host
        )
        high_vulns = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM web_enum we JOIN hosts h ON h.id = we.host_id {where_host}",
            params_host
        )
        total_web_findings = cur.fetchone()[0]

        cur.execute(f"SELECT COUNT(*) FROM scans {where_eng}", params_eng)
        total_scans = cur.fetchone()[0]

        conn.close()
        return {
            "total_hosts":        total_hosts,
            "total_ports":        total_ports,
            "open_ports":         open_ports,
            "web_ports":          web_ports,
            "total_vulns":        total_vulns,
            "critical_vulns":     critical_vulns,
            "high_vulns":         high_vulns,
            "total_web_findings": total_web_findings,
            "total_scans":        total_scans,
        }

    except sqlite3.Error as e:
        logger.error(f"Error en get_summary_stats: {e}")
        return {}


def list_engagements() -> list:
    """Retorna todos los engagements como lista de dicts."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            SELECT e.*,
                   COUNT(DISTINCT h.id) AS host_count,
                   COUNT(DISTINCT p.id) AS port_count
            FROM   engagements e
            LEFT JOIN hosts h ON h.engagement_id = e.id
            LEFT JOIN ports p ON p.host_id = h.id
            GROUP BY e.id
            ORDER BY e.created_at DESC
        """)
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        return rows
    except sqlite3.Error as e:
        logger.error(f"Error en list_engagements: {e}")
        return []


def get_hosts_for_engagement(engagement_id: int) -> list:
    """Retorna todos los hosts de un engagement con conteo de puertos abiertos."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            SELECT h.*,
                   COUNT(DISTINCT CASE WHEN p.state = 'open' THEN p.id END) AS open_port_count
            FROM   hosts h
            LEFT JOIN ports p ON p.host_id = h.id
            WHERE  h.engagement_id = ?
            GROUP BY h.id
            ORDER BY h.ip_address
        """, (engagement_id,))
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        return rows
    except sqlite3.Error as e:
        logger.error(f"Error en get_hosts_for_engagement: {e}")
        return []


def get_ports_for_host(host_id: int, only_open: bool = False) -> list:
    """Retorna puertos de un host con sus vulnerabilidades agrupadas."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        state_filter = "AND p.state = 'open'" if only_open else ""
        cur.execute(f"""
            SELECT p.*,
                   COUNT(v.id) AS vuln_count,
                   MAX(v.cvss_score) AS max_cvss,
                   GROUP_CONCAT(v.cve_id, ', ') AS cves
            FROM   ports p
            LEFT JOIN vulnerabilities v ON v.port_id = p.id
            WHERE  p.host_id = ? {state_filter}
            GROUP BY p.id
            ORDER BY p.port_number
        """, (host_id,))
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        return rows
    except sqlite3.Error as e:
        logger.error(f"Error en get_ports_for_host: {e}")
        return []


def upsert_host(engagement_id: int, ip: str, **kwargs):
    """INSERT OR UPDATE de un host. Retorna el host_id."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            INSERT INTO hosts (engagement_id, ip_address, hostname, mac_address,
                               os_family, os_detail, os_accuracy, status, scan_profile)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(engagement_id, ip_address) DO UPDATE SET
                hostname    = COALESCE(NULLIF(excluded.hostname,''),    hosts.hostname),
                mac_address = COALESCE(NULLIF(excluded.mac_address,''), hosts.mac_address),
                os_family   = COALESCE(NULLIF(excluded.os_family,'Unknown'), hosts.os_family),
                os_detail   = COALESCE(NULLIF(excluded.os_detail,''),  hosts.os_detail),
                os_accuracy = MAX(excluded.os_accuracy,                 hosts.os_accuracy),
                status      = excluded.status,
                scan_profile= excluded.scan_profile,
                last_seen   = strftime('%Y-%m-%dT%H:%M:%S','now')
        """, (
            engagement_id, ip,
            kwargs.get("hostname", ""),
            kwargs.get("mac_address", ""),
            kwargs.get("os_family", "Unknown"),
            kwargs.get("os_detail", ""),
            kwargs.get("os_accuracy", 0),
            kwargs.get("status", "up"),
            kwargs.get("scan_profile", ""),
        ))
        conn.commit()
        cur.execute(
            "SELECT id FROM hosts WHERE engagement_id = ? AND ip_address = ?",
            (engagement_id, ip)
        )
        row = cur.fetchone()
        conn.close()
        return row["id"] if row else None
    except sqlite3.Error as e:
        logger.error(f"Error en upsert_host ({ip}): {e}")
        return None


def upsert_port(host_id: int, port_number: int, protocol: str = "tcp", **kwargs):
    """INSERT OR UPDATE de un puerto. Retorna el port_id."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            INSERT INTO ports (host_id, port_number, protocol, state,
                               service_name, service_product, service_version,
                               service_extra, banner, tunnel, script_output)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(host_id, port_number, protocol) DO UPDATE SET
                state           = excluded.state,
                service_name    = COALESCE(NULLIF(excluded.service_name,''),    ports.service_name),
                service_product = COALESCE(NULLIF(excluded.service_product,''), ports.service_product),
                service_version = COALESCE(NULLIF(excluded.service_version,''), ports.service_version),
                service_extra   = COALESCE(NULLIF(excluded.service_extra,''),   ports.service_extra),
                banner          = COALESCE(NULLIF(excluded.banner,''),          ports.banner),
                tunnel          = COALESCE(NULLIF(excluded.tunnel,''),          ports.tunnel),
                script_output   = COALESCE(NULLIF(excluded.script_output,''),   ports.script_output),
                last_scanned    = strftime('%Y-%m-%dT%H:%M:%S','now')
        """, (
            host_id, port_number, protocol,
            kwargs.get("state", "open"),
            kwargs.get("service_name", ""),
            kwargs.get("service_product", ""),
            kwargs.get("service_version", ""),
            kwargs.get("service_extra", ""),
            kwargs.get("banner", ""),
            kwargs.get("tunnel", ""),
            kwargs.get("script_output", ""),
        ))
        conn.commit()
        cur.execute(
            "SELECT id FROM ports WHERE host_id = ? AND port_number = ? AND protocol = ?",
            (host_id, port_number, protocol)
        )
        row = cur.fetchone()
        conn.close()
        return row["id"] if row else None
    except sqlite3.Error as e:
        logger.error(f"Error en upsert_port ({port_number}/{protocol}): {e}")
        return None


def insert_web_finding(host_id: int, port_id, **kwargs):
    """Inserta un hallazgo de enumeración web. Retorna el ID insertado."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            INSERT INTO web_enum
                (host_id, port_id, enum_type, url, path, http_status,
                 response_size, redirect_url, words, lines,
                 tool_used, wordlist_used, scan_id, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            host_id, port_id,
            kwargs.get("enum_type", "dir"),
            kwargs.get("url", ""),
            kwargs.get("path", "/"),
            kwargs.get("http_status", 0),
            kwargs.get("response_size", 0),
            kwargs.get("redirect_url", ""),
            kwargs.get("words", 0),
            kwargs.get("lines", 0),
            kwargs.get("tool_used", "ffuf"),
            kwargs.get("wordlist_used", ""),
            kwargs.get("scan_id", ""),
            kwargs.get("notes", ""),
        ))
        conn.commit()
        last_id = cur.lastrowid
        conn.close()
        return last_id
    except sqlite3.Error as e:
        logger.error(f"Error en insert_web_finding: {e}")
        return None


def register_scan(engagement_id: int, tool: str, target: str,
                  scan_uuid: str, command_run: str = "", profile: str = ""):
    """Registra el inicio de un escaneo. Retorna el scan ID de la DB."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            INSERT INTO scans (engagement_id, scan_uuid, tool, profile,
                               target, command_run, status)
            VALUES (?, ?, ?, ?, ?, ?, 'running')
        """, (engagement_id, scan_uuid, tool, profile, target, command_run))
        conn.commit()
        scan_id = cur.lastrowid
        conn.close()
        return scan_id
    except sqlite3.Error as e:
        logger.error(f"Error en register_scan: {e}")
        return None


def finalize_scan(scan_id: int, status: str, hosts_found: int = 0,
                  ports_found: int = 0, findings_count: int = 0,
                  output_file: str = "", error_message: str = "") -> bool:
    """Actualiza el estado final de un scan."""
    try:
        conn = get_connection()
        conn.execute("""
            UPDATE scans SET
                status          = ?,
                hosts_found     = ?,
                ports_found     = ?,
                findings_count  = ?,
                output_file     = ?,
                error_message   = ?,
                finished_at     = strftime('%Y-%m-%dT%H:%M:%S','now'),
                duration_secs   = CAST(
                    (julianday(strftime('%Y-%m-%dT%H:%M:%S','now')) -
                     julianday(started_at)) * 86400 AS INTEGER
                )
            WHERE id = ?
        """, (status, hosts_found, ports_found, findings_count,
              output_file, error_message, scan_id))
        conn.commit()
        conn.close()
        return True
    except sqlite3.Error as e:
        logger.error(f"Error en finalize_scan ({scan_id}): {e}")
        return False


# ─── Entry point directo (para testing) ──────────────────────────────────────

if __name__ == "__main__":
    print(f"[*] Inicializando Siege Mapper DB en: {DB_PATH}")
    success = init_db()
    if success:
        print("[+] Base de datos creada/verificada exitosamente.")
        print(f"[+] Ubicacion: {DB_PATH}")
        stats = get_summary_stats()
        print(f"[+] Stats iniciales: {stats}")
    else:
        print("[-] ERROR: Fallo la inicializacion. Revisa el log en data/siege_mapper.log")
        exit(1)
