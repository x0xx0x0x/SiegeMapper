"""
modules/scanner.py
==================
Módulo 2: 📡 Escaneo de Infraestructura

Flujo:
  1. Seleccionar o crear un Engagement activo
  2. Ingresar IP/CIDR objetivo (validación con regex)
  3. Elegir perfil de Nmap (Ping Sweep / Top 1000 / Exhaustivo)
  4. Ejecutar nmap -oX vía subprocess
  5. Parsear XML y persistir en SQLite (upsert_host / upsert_port)
  6. Mostrar resultados en tiempo real

Manejo de errores:
  - Input inválido (regex)        → st.error, bloquea ejecución
  - nmap no en $PATH              → st.error con instrucciones
  - 0 hosts activos               → st.warning, sin parsear puertos
  - Sin privilegios root          → st.warning para perfiles avanzados
  - Timeout / proceso fallido     → st.error con stderr capturado
"""

import os
import re
import uuid
import shutil
import subprocess
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime

import streamlit as st
import pandas as pd

# ── Importar helpers de DB ────────────────────────────────────────────────────
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from database import (
    get_connection,
    list_engagements,
    get_hosts_for_engagement,
    get_ports_for_host,
    upsert_host,
    upsert_port,
    register_scan,
    finalize_scan,
)

# ── Constantes ────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent.parent
SCANS_DIR  = BASE_DIR / "scans" / "xml"
SCANS_DIR.mkdir(parents=True, exist_ok=True)

# Regex para validar IP, IP/CIDR, hostname y rangos simples
VALID_TARGET_RE = re.compile(
    r"""^(
        # IPv4 simple
        (?:\d{1,3}\.){3}\d{1,3}
        # IPv4/CIDR
        |(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}
        # Rango de IP: 192.168.1.1-254
        |(?:\d{1,3}\.){3}\d{1,3}-\d{1,3}
        # Hostname
        |(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}
        # Wildcard nmap: 192.168.1.*
        |(?:\d{1,3}\.){2}\d{1,3}\.\*
    )$""",
    re.VERBOSE,
)

# Perfiles de Nmap
NMAP_PROFILES = {
    "🔍  Ping Sweep  (rápido, sin puertos)": {
        "args":    ["-sn", "-T4"],
        "label":   "ping_sweep",
        "desc":    "Descubre hosts vivos. Sin escaneo de puertos. No requiere root.",
        "needs_root": False,
    },
    "🚀  Top 1000 Puertos  (estándar)": {
        "args":    ["-sS", "-sV", "--top-ports", "1000", "-T4", "--open"],
        "label":   "top1000",
        "desc":    "SYN scan + detección de versiones. Requiere root para SYN (-sS).",
        "needs_root": True,
    },
    "💣  Exhaustivo  (completo, lento)": {
        "args":    ["-sS", "-sV", "-sC", "-O", "-p-", "-T4", "--open"],
        "label":   "exhaustive",
        "desc":    "Todos los puertos + scripts NSE + OS detection. Requiere root.",
        "needs_root": True,
    },
    "🌐  Web Focus  (puertos web)": {
        "args":    ["-sS", "-sV", "-sC", "-p", "80,443,8080,8443,8000,3000,5000,9000", "-T4", "--open"],
        "label":   "web_focus",
        "desc":    "Sólo puertos web comunes + scripts HTTP de NSE. Requiere root.",
        "needs_root": True,
    },
    "🔒  UDP Scan  (servicios UDP)": {
        "args":    ["-sU", "--top-ports", "100", "-T3"],
        "label":   "udp_top100",
        "desc":    "Top 100 puertos UDP. Lento por naturaleza. Requiere root.",
        "needs_root": True,
    },
}

SEVERITY_COLOR = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🔵",
    "info":     "⚪",
}

# ─────────────────────────────────────────────────────────────────────────────
# Parser XML de Nmap
# ─────────────────────────────────────────────────────────────────────────────

def parse_nmap_xml(xml_path: str) -> dict:
    """
    Parsea el XML generado por nmap -oX.

    Returns:
        {
          "hosts": [
            {
              "ip": str,
              "hostname": str,
              "status": "up"|"down",
              "os_family": str,
              "os_detail": str,
              "os_accuracy": int,
              "mac": str,
              "ports": [
                {
                  "port": int,
                  "protocol": str,
                  "state": str,
                  "service": str,
                  "product": str,
                  "version": str,
                  "extra": str,
                  "tunnel": str,
                  "scripts": str,  # JSON blob
                }
              ]
            }
          ],
          "scan_stats": {"elapsed": str, "hosts_up": int, "hosts_total": int}
        }
    """
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as e:
        raise ValueError(f"XML de Nmap malformado: {e}")

    result = {"hosts": [], "scan_stats": {}}

    # Stats globales
    run_stats = root.find("runstats")
    if run_stats is not None:
        finished = run_stats.find("finished")
        hosts_el = run_stats.find("hosts")
        result["scan_stats"] = {
            "elapsed":     finished.get("elapsed", "0") if finished is not None else "0",
            "hosts_up":    int(hosts_el.get("up", 0)) if hosts_el is not None else 0,
            "hosts_total": int(hosts_el.get("total", 0)) if hosts_el is not None else 0,
        }

    for host_el in root.findall("host"):
        # Estado del host
        status_el = host_el.find("status")
        status    = status_el.get("state", "unknown") if status_el is not None else "unknown"

        # IP y hostname
        ip = ""
        hostname = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                pass  # se maneja abajo

        mac = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "mac":
                mac = addr.get("addr", "")

        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        # OS fingerprint
        os_family = "Unknown"
        os_detail = ""
        os_accuracy = 0
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                os_detail   = osmatch.get("name", "")
                os_accuracy = int(osmatch.get("accuracy", 0))
                osclass_el  = osmatch.find("osclass")
                if osclass_el is not None:
                    os_family = osclass_el.get("osfamily", "Unknown")

        # Puertos
        ports_data = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                portid   = int(port_el.get("portid", 0))
                protocol = port_el.get("protocol", "tcp")

                state_el = port_el.find("state")
                state    = state_el.get("state", "unknown") if state_el is not None else "unknown"

                svc_el  = port_el.find("service")
                service = product = version = extra = tunnel = ""
                if svc_el is not None:
                    service = svc_el.get("name", "")
                    product = svc_el.get("product", "")
                    version = svc_el.get("version", "")
                    extra   = svc_el.get("extrainfo", "")
                    tunnel  = svc_el.get("tunnel", "")

                # Scripts NSE → JSON blob
                scripts = {}
                for script_el in port_el.findall("script"):
                    scripts[script_el.get("id", "")] = script_el.get("output", "")
                script_blob = json.dumps(scripts, ensure_ascii=False) if scripts else ""

                ports_data.append({
                    "port":     portid,
                    "protocol": protocol,
                    "state":    state,
                    "service":  service,
                    "product":  product,
                    "version":  version,
                    "extra":    extra,
                    "tunnel":   tunnel,
                    "scripts":  script_blob,
                })

        if ip:
            result["hosts"].append({
                "ip":          ip,
                "hostname":    hostname,
                "status":      status,
                "os_family":   os_family,
                "os_detail":   os_detail,
                "os_accuracy": os_accuracy,
                "mac":         mac,
                "ports":       ports_data,
            })

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Persistencia en SQLite
# ─────────────────────────────────────────────────────────────────────────────

def persist_scan_results(engagement_id: int, parsed: dict, scan_profile: str) -> tuple:
    """
    Persiste los resultados del parseo en SQLite.

    Returns:
        (hosts_inserted, ports_inserted)
    """
    hosts_count = 0
    ports_count = 0

    for host_data in parsed["hosts"]:
        if host_data["status"] != "up":
            continue

        host_id = upsert_host(
            engagement_id=engagement_id,
            ip=host_data["ip"],
            hostname=host_data.get("hostname", ""),
            mac_address=host_data.get("mac", ""),
            os_family=host_data.get("os_family", "Unknown"),
            os_detail=host_data.get("os_detail", ""),
            os_accuracy=host_data.get("os_accuracy", 0),
            status="up",
            scan_profile=scan_profile,
        )

        if host_id is None:
            continue
        hosts_count += 1

        for port_data in host_data.get("ports", []):
            if port_data["state"] not in ("open", "open|filtered"):
                continue

            port_id = upsert_port(
                host_id=host_id,
                port_number=port_data["port"],
                protocol=port_data["protocol"],
                state=port_data["state"],
                service_name=port_data.get("service", ""),
                service_product=port_data.get("product", ""),
                service_version=port_data.get("version", ""),
                service_extra=port_data.get("extra", ""),
                tunnel=port_data.get("tunnel", ""),
                script_output=port_data.get("scripts", ""),
            )
            if port_id:
                ports_count += 1

    return hosts_count, ports_count


# ─────────────────────────────────────────────────────────────────────────────
# UI — Helpers de renderizado
# ─────────────────────────────────────────────────────────────────────────────

def _render_engagement_selector() -> int | None:
    """Selector de engagement activo. Retorna engagement_id o None."""
    engagements = list_engagements()
    active = [e for e in engagements if e["status"] == "active"]

    if not active:
        st.info(
            "ℹ️ No hay engagements activos. Crea uno nuevo abajo para comenzar.",
            icon="📋",
        )

    col_sel, col_new = st.columns([3, 1])

    with col_new:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("➕ Nuevo Engagement", use_container_width=True):
            st.session_state["show_new_engagement"] = True

    if st.session_state.get("show_new_engagement"):
        with st.expander("📋 Crear Engagement", expanded=True):
            c1, c2 = st.columns(2)
            with c1:
                eng_name   = st.text_input(t("Engagement Name", "Nombre del Engagement"), placeholder="Acme Corp Q2-2025")
                eng_target = st.text_input("Target principal (IP/dominio)", placeholder="192.168.1.0/24")
            with c2:
                eng_status = st.selectbox("Estado inicial", ["active", "paused"])
                eng_scope  = st.text_area("Notas de alcance", placeholder="Solo IPs en 192.168.1.x/24...", height=80)

            bc1, bc2 = st.columns(2)
            with bc1:
                if st.button("💾 Crear", use_container_width=True):
                    if not eng_name.strip() or not eng_target.strip():
                        st.error("Nombre y Target son obligatorios.")
                    else:
                        try:
                            conn = get_connection()
                            conn.execute(
                                "INSERT INTO engagements (name, target, scope_notes, status) VALUES (?,?,?,?)",
                                (eng_name.strip(), eng_target.strip(), eng_scope.strip(), eng_status),
                            )
                            conn.commit()
                            conn.close()
                            st.success(f"✅ Engagement **{eng_name}** creado.")
                            st.session_state["show_new_engagement"] = False
                            st.rerun()
                        except Exception as ex:
                            st.error(f"Error al crear engagement: `{ex}`")
            with bc2:
                if st.button("✖ Cancelar", use_container_width=True):
                    st.session_state["show_new_engagement"] = False
                    st.rerun()

    # Recargar lista tras posibles cambios
    engagements = list_engagements()
    active = [e for e in engagements if e["status"] == "active"]

    if not active:
        return None

    with col_sel:
        options_map = {f"{e['name']}  [{e['target']}]": e["id"] for e in active}
        selected_key = st.selectbox(
            "Engagement activo",
            options=list(options_map.keys()),
            key="engagement_selector",
        )
        return options_map[selected_key]


def _status_badge(state: str) -> str:
    badges = {
        "open":         "🟢 open",
        "filtered":     "🟡 filtered",
        "closed":       "🔴 closed",
        "open|filtered":"🟡 open|filtered",
    }
    return badges.get(state, state)


# ─────────────────────────────────────────────────────────────────────────────
# Render principal
# ─────────────────────────────────────────────────────────────────────────────

def render():
    IS_ROOT = (os.geteuid() == 0)
    from modules.lang_utils import t

    # ── Header ────────────────────────────────────────────────────────────────
    st.markdown(f"""
    <h1 style="font-family:'JetBrains Mono',monospace; color:#00ff00;
               font-size:1.8rem; margin-bottom:0.2rem;">
        {t("📡 Infrastructure Scan", "📡 Escaneo de Infraestructura")}
    </h1>
    <p style="color:#8b949e; font-family:'Inter',sans-serif; margin-top:0;">
        {t("Active reconnaissance module powered by Nmap. Manage targets, configure profiles, and execute structural network mapping.", "Módulo de reconocimiento activo mediante Nmap. Configura perfiles y mapea la estructura de red.")}
    </p>
    <hr>
    """, unsafe_allow_html=True)

    # ── Verificar nmap ────────────────────────────────────────────────────────
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        st.error(
            "❌ **Nmap no encontrado en el sistema.**\n\n"
            "Instálalo con:\n"
            "```bash\n"
            "sudo apt-get install -y nmap   # Debian/Ubuntu/Kali\n"
            "sudo pacman -S nmap            # Arch\n"
            "sudo dnf install nmap          # Fedora\n"
            "```",
        )
        return

    st.success(f"✅ Nmap detectado: `{nmap_bin}`", icon="🔍")

    # ── Selector de Engagement ────────────────────────────────────────────────
    st.markdown(t("### 1️⃣ Target Engagement", "### 1️⃣ Engagement Objetivo"))
    engagement_id = _render_engagement_selector()

    if engagement_id is None:
        st.stop()

    st.divider()

    # ── Configuración del Escaneo ─────────────────────────────────────────────
    st.markdown(t("### 2️⃣ Target Input & Profile", "### 2️⃣ Objetivo & Perfil"))
    
    col_target, col_profile = st.columns([2, 2])

    with col_target:
        target_input = st.text_input(
            t("Target Network (IP, CIDR, Range or Hostname)", "Red Objetivo (IP, CIDR, Rango o Hostname)"),
            placeholder="Ej: 192.168.1.0/24, 10.10.10.5, scanme.nmap.org",
            help=t("Supports single IPs, subnets (CIDR), ranges (192.168.1.1-50), and domain names.", "Soporta IPs, subredes (CIDR), rangos (192.168.1.1-50) y dominios."),
            key="nmap_target",
        )

    with col_profile:
        profile_label = st.selectbox(
            "Perfil de escaneo",
            options=list(NMAP_PROFILES.keys()),
            key="nmap_profile",
        )

    profile_info = NMAP_PROFILES[profile_label]

    # Descripción del perfil seleccionado
    col_desc, col_args = st.columns([2, 2])
    with col_desc:
        st.caption(f"ℹ️ {profile_info['desc']}")
    with col_args:
        args_str = "nmap " + " ".join(profile_info["args"]) + " <TARGET> -oX <output.xml>"
        st.code(args_str, language="bash")

    # Warning root si el perfil lo requiere
    if profile_info["needs_root"] and not IS_ROOT:
        st.warning(
            f"⚠️ El perfil **{profile_label.strip()}** requiere root. "
            "Nmap fallará o degenerará a un TCP Connect scan menos sigiloso.",
            icon="🔒",
        )

    # Opciones avanzadas (expander)
    with st.expander("⚙️ Opciones avanzadas", expanded=False):
        col_a1, col_a2, col_a3 = st.columns(3)
        with col_a1:
            custom_args = st.text_input(
                "Argumentos adicionales",
                placeholder="--script vuln  --exclude 10.0.0.1",
                help="Se añaden al final del comando Nmap",
            )
        with col_a2:
            timeout_secs = st.number_input(
                "Timeout (segundos)", min_value=30, max_value=3600,
                value=300, step=30,
                help="Tiempo máximo de espera para el escaneo",
            )
        with col_a3:
            exclude_ports = st.text_input(
                "Excluir puertos",
                placeholder="22,3389",
                help="Puertos a excluir (separados por coma)",
            )

    st.divider()

    # ── Botón de escaneo ──────────────────────────────────────────────────────
    col_btn, col_status = st.columns([1, 3])
    with col_btn:
        run_scan = st.button(
            t("🚀 LAUNCH SCAN", "🚀 LANZAR ESCANEO"),
            use_container_width=True,
            type="primary",
            key="btn_run_scan",
        )

    # ── Historial de scans del engagement ────────────────────────────────────
    _render_scan_history(engagement_id)

    # ── Hosts descubiertos ────────────────────────────────────────────────────
    _render_hosts_table(engagement_id)

    # ── Lógica de ejecución ───────────────────────────────────────────────────
    if not run_scan:
        return

    # Validar target
    target = target_input.strip()
    if not target:
        st.error("❌ El campo de objetivo está vacío. Introduce una IP, CIDR o hostname.")
        return

    if not VALID_TARGET_RE.match(target):
        st.error(
            f"❌ **Target inválido:** `{target}`\n\n"
            "Formatos aceptados:\n"
            "- IP simple: `192.168.1.1`\n"
            "- CIDR: `192.168.1.0/24`\n"
            "- Rango: `192.168.1.1-254`\n"
            "- Hostname: `target.local`\n"
        )
        return

    # Construir comando
    scan_uuid = str(uuid.uuid4())
    xml_out   = str(SCANS_DIR / f"scan_{scan_uuid[:8]}.xml")

    cmd = [nmap_bin] + profile_info["args"]

    if exclude_ports.strip():
        cmd += ["--exclude-ports", exclude_ports.strip()]

    if custom_args.strip():
        cmd += custom_args.strip().split()

    cmd += ["-oX", xml_out, target]

    # Registrar en DB
    scan_db_id = register_scan(
        engagement_id=engagement_id,
        tool="nmap",
        target=target,
        scan_uuid=scan_uuid,
        command_run=" ".join(cmd),
        profile=profile_info["label"],
    )

    # Ejecutar con feedback en tiempo real
    st.markdown("### ⚡ Ejecutando Escaneo")
    st.code(" ".join(cmd), language="bash")

    progress_bar  = st.progress(0, text="Iniciando Nmap...")
    log_container = st.empty()
    log_lines     = []

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        # Leer stderr en tiempo real (Nmap loguea progreso ahí)
        import select, time
        start_time = time.time()

        while True:
            elapsed = time.time() - start_time
            pct     = min(int((elapsed / timeout_secs) * 95), 95)

            # Poll: leer líneas disponibles
            reads = [process.stderr]
            ret   = select.select(reads, [], [], 0.5)
            if ret[0]:
                line = process.stderr.readline()
                if line:
                    line = line.rstrip()
                    log_lines.append(line)
                    progress_bar.progress(pct, text=f"Escaneando... {int(elapsed)}s")
                    # Mostrar últimas 8 líneas
                    log_container.code(
                        "\n".join(log_lines[-8:]),
                        language="bash",
                    )

            if process.poll() is not None:
                break

            if elapsed > timeout_secs:
                process.kill()
                raise TimeoutError(f"Timeout tras {timeout_secs}s")

        returncode = process.wait()
        stderr_full = "\n".join(log_lines)

        if returncode != 0:
            finalize_scan(
                scan_db_id, "failed",
                error_message=stderr_full[-500:],
                output_file=xml_out,
            )
            st.error(
                f"❌ **Nmap terminó con error (código {returncode}).**\n\n"
                "Salida de error:\n"
                f"```\n{stderr_full[-600:]}\n```"
            )
            return

        progress_bar.progress(97, text="Parseando resultados XML...")

    except TimeoutError as e:
        finalize_scan(scan_db_id, "failed", error_message=str(e))
        st.error(f"⏱️ **Timeout:** {e}. Considera reducir el rango o aumentar el timeout.")
        return

    except FileNotFoundError:
        finalize_scan(scan_db_id, "failed", error_message="nmap binary not found")
        st.error("❌ El binario de Nmap desapareció durante la ejecución.")
        return

    except Exception as e:
        finalize_scan(scan_db_id, "failed", error_message=str(e))
        st.error(f"❌ Error inesperado durante el escaneo: `{type(e).__name__}: {e}`")
        return

    # ── Parsear XML ───────────────────────────────────────────────────────────
    try:
        parsed = parse_nmap_xml(xml_out)
    except (ValueError, FileNotFoundError) as e:
        finalize_scan(scan_db_id, "failed", error_message=str(e), output_file=xml_out)
        st.error(f"❌ **Error al parsear el XML de Nmap:** `{e}`")
        return

    stats = parsed.get("scan_stats", {})
    hosts_up = stats.get("hosts_up", 0)

    if hosts_up == 0:
        finalize_scan(
            scan_db_id, "completed",
            hosts_found=0, ports_found=0,
            output_file=xml_out,
        )
        progress_bar.progress(100, text="Escaneo completado.")
        st.warning(
            "⚠️ **No se detectaron hosts vivos** en el rango objetivo.\n\n"
            "Posibles causas:\n"
            "- El objetivo no está activo o bloquea pings\n"
            "- Firewall filtrando paquetes ICMP\n"
            "- CIDR o rango incorrecto\n\n"
            f"**Tiempo transcurrido:** {stats.get('elapsed','?')}s · "
            f"**Hosts escaneados:** {stats.get('hosts_total','?')}",
        )
        return

    # ── Persistir en DB ───────────────────────────────────────────────────────
    progress_bar.progress(98, text="Guardando en base de datos...")
    try:
        hosts_saved, ports_saved = persist_scan_results(
            engagement_id=engagement_id,
            parsed=parsed,
            scan_profile=profile_info["label"],
        )
    except Exception as e:
        finalize_scan(scan_db_id, "failed", error_message=str(e), output_file=xml_out)
        st.error(f"❌ Error al guardar en la DB: `{type(e).__name__}: {e}`")
        return

    finalize_scan(
        scan_db_id, "completed",
        hosts_found=hosts_saved,
        ports_found=ports_saved,
        output_file=xml_out,
    )

    progress_bar.progress(100, text="✅ Escaneo completado.")

    # ── Resumen de resultados ──────────────────────────────────────────────────
    st.markdown("### 📊 Resultados del Escaneo")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("⏱️ Duración",    f"{float(stats.get('elapsed','0')):.1f}s")
    m2.metric("🖥️ Hosts vivos", hosts_saved)
    m3.metric("🔌 Puertos open", ports_saved)
    m4.metric("📁 XML guardado", f"scans/xml/scan_{scan_uuid[:8]}.xml")

    # Tabla de hosts encontrados
    if parsed["hosts"]:
        rows = []
        for h in parsed["hosts"]:
            if h["status"] != "up":
                continue
            open_p = [p for p in h["ports"] if p["state"] in ("open","open|filtered")]
            rows.append({
                t("IP", "IP"):           h["ip"],
                t("Hostname", "Hostname"):     h.get("hostname",""),
                t("OS", "OS"):           h.get("os_detail","Unknown")[:40],
                "Puertos Open": len(open_p),
                "Servicios":    ", ".join(
                    f"{p['port']}/{p['protocol']} ({p['service']})" for p in open_p[:6]
                ) + ("..." if len(open_p) > 6 else ""),
            })
        if rows:
            st.dataframe(
                pd.DataFrame(rows),
                use_container_width=True,
                hide_index=True,
            )

    st.info(
        f"💾 Datos persistidos en la DB. Ve al **Mapa de Asedio** para visualizar el grafo de red.",
        icon="🗺️",
    )

    # Refrescar tablas
    st.rerun()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers de renderizado de historial y tabla de hosts
# ─────────────────────────────────────────────────────────────────────────────

def _render_scan_history(engagement_id: int):
    """Muestra el historial de scans del engagement actual."""
    st.markdown("### 📜 Historial de Escaneos")

    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            SELECT scan_uuid, tool, profile, target, status,
                   hosts_found, ports_found, started_at, duration_secs,
                   error_message
            FROM scans
            WHERE engagement_id = ?
            ORDER BY started_at DESC
            LIMIT 20
        """, (engagement_id,))
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
    except Exception as e:
        st.error(f"Error al leer historial: `{e}`")
        return

    if not rows:
        st.info("Sin escaneos previos para este engagement.", icon="📋")
        return

    status_icon = {
        "completed": "✅",
        "failed":    "❌",
        "running":   "⏳",
        "cancelled": "⛔",
    }

    df = pd.DataFrame([{
        "Estado":     status_icon.get(r["status"], "?") + " " + r["status"],
        "Herramienta": r["tool"],
        "Perfil":     r["profile"],
        "Objetivo":   r["target"],
        "Hosts":      r["hosts_found"],
        "Puertos":    r["ports_found"],
        "Duración":   f"{r['duration_secs']}s",
        "Fecha":      r["started_at"][:16].replace("T"," "),
    } for r in rows])

    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_hosts_table(engagement_id: int):
    """Muestra los hosts descubiertos con sus puertos."""
    st.markdown("### 🖥️ Hosts Descubiertos")

    hosts = get_hosts_for_engagement(engagement_id)
    if not hosts:
        st.info(
            "Sin hosts registrados. Ejecuta un escaneo para poblar el mapa.",
            icon="📡",
        )
        return

    # Selector de host para detalle de puertos
    col_h, col_p = st.columns([2, 3])

    with col_h:
        df_hosts = pd.DataFrame([{
            t("IP", "IP"):          h["ip_address"],
            t("Hostname", "Hostname"):    h["hostname"] or "—",
            t("OS", "OS"):          h["os_family"],
            "Puertos Open": h["open_port_count"],
            "Visto":       h["last_seen"][:10],
        } for h in hosts])
        st.dataframe(df_hosts, use_container_width=True, hide_index=True)

    with col_p:
        host_options = {f"{h['ip_address']}  ({h['hostname'] or 'sin hostname'})": h["id"] for h in hosts}
        sel_host_label = st.selectbox(
            "Ver puertos de host",
            options=list(host_options.keys()),
            key="host_detail_selector",
        )
        sel_host_id = host_options[sel_host_label]
        ports = get_ports_for_host(sel_host_id)

        if not ports:
            st.info("Sin puertos registrados para este host.", icon="🔌")
        else:
            df_ports = pd.DataFrame([{
                "Puerto":   p["port_number"],
                "Proto":    p["protocol"],
                "Estado":   _status_badge(p["state"]),
                "Servicio": p["service_name"],
                "Producto": p["service_product"],
                "Versión":  p["service_version"],
                "CVEs":     p.get("vuln_count", 0),
            } for p in ports])
            st.dataframe(df_ports, use_container_width=True, hide_index=True)
