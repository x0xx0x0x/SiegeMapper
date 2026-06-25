"""
modules/dashboard.py
====================
Módulo 1: 🗺️ Mapa de Asedio — Dashboard Central

Flujo:
  1. KPIs globales (métricas de la DB)
  2. Selector de Engagement
  3. Filtros de visualización (puertos web / infraestructura / todos)
  4. Grafo Pyvis interactivo: Red → Hosts → Puertos
  5. Panel de detalle al seleccionar un host/puerto (st.selectbox)
  6. Fallback a st.dataframe si Pyvis falla

Manejo de errores:
  - DB vacía       → st.info con instrucciones
  - Pyvis crash    → except renderiza DataFrame
  - Engagement sin hosts → st.warning contextual
"""

import os
import json
import tempfile
import streamlit as st
import pandas as pd
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from database import (
    get_connection,
    list_engagements,
    get_hosts_for_engagement,
    get_ports_for_host,
    get_summary_stats,
)

# ── Paleta de colores del grafo ───────────────────────────────────────────────
COLORS = {
    "network":   "#00ff00",   # Verde neón — nodo raíz
    "host_up":   "#58a6ff",   # Azul — hosts activos
    "host_down": "#484f58",   # Gris — hosts inactivos
    "port_web":  "#ffa657",   # Naranja — puertos web
    "port_infra":"#ff7b72",   # Rojo — infra (SSH, RDP, SMB)
    "port_db":   "#bc8cff",   # Morado — bases de datos
    "port_other":"#8b949e",   # Gris claro — resto
    "edge":      "#30363d",
    "edge_web":  "#ffa65788",
    "edge_infra":"#ff7b7288",
}

# Clasificación de puertos por categoría
WEB_PORTS   = {80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
INFRA_PORTS = {22, 21, 23, 25, 53, 110, 135, 139, 389, 445, 3389, 5985, 5986}
DB_PORTS    = {1433, 1521, 3306, 5432, 6379, 27017, 5984}


def _port_color(port_number: int) -> str:
    if port_number in WEB_PORTS:
        return COLORS["port_web"]
    if port_number in INFRA_PORTS:
        return COLORS["port_infra"]
    if port_number in DB_PORTS:
        return COLORS["port_db"]
    return COLORS["port_other"]


def _port_category(port_number: int) -> str:
    if port_number in WEB_PORTS:
        return "web"
    if port_number in INFRA_PORTS:
        return "infra"
    if port_number in DB_PORTS:
        return "db"
    return "other"


def _severity_color(severity: str) -> str:
    return {
        "critical": "#ff0000",
        "high":     "#ff8800",
        "medium":   "#ffff00",
        "low":      "#00aaff",
        "info":     "#8b949e",
    }.get(severity, "#8b949e")


def _severity_icon(severity: str) -> str:
    return {
        "critical": "🔴",
        "high":     "🟠",
        "medium":   "🟡",
        "low":      "🔵",
        "info":     "⚪",
    }.get(severity, "⚪")


# ── Construcción del grafo Pyvis ───────────────────────────────────────────────

def _build_pyvis_graph(hosts: list, filter_mode: str, engagement_target: str) -> str:
    """
    Construye el grafo Pyvis y retorna el HTML como string.

    Args:
        hosts:             Lista de dicts de hosts (con open_port_count)
        filter_mode:       "all" | "web" | "infra" | "db"
        engagement_target: IP/CIDR del engagement (nodo raíz)

    Returns:
        HTML string del grafo listo para renderizar.

    Raises:
        ImportError si pyvis no está instalado.
        Exception para cualquier otro fallo de renderizado.
    """
    from pyvis.network import Network

    net = Network(
        height="580px",
        width="100%",
        bgcolor="#0e1117",
        font_color="#fafafa",
        directed=False,
    )
    net.barnes_hut(
        gravity=-8000,
        central_gravity=0.4,
        spring_length=180,
        spring_strength=0.05,
        damping=0.09,
    )

    # ── Nodo raíz (red/target) ────────────────────────────────────────────
    net.add_node(
        "root",
        label=f"🎯\n{engagement_target}",
        color=COLORS["network"],
        size=35,
        font={"size": 14, "color": "#00ff00", "bold": True},
        shape="diamond",
        title=f"<b style='color:#00ff00'>Target: {engagement_target}</b><br>"
              f"Hosts vivos: {len([h for h in hosts if h.get('status')=='up'])}",
        borderWidth=2,
        borderWidthSelected=4,
    )

    for host in hosts:
        host_id_str = f"host_{host['id']}"
        ip          = host["ip_address"]
        hostname    = host.get("hostname") or ""
        os_family   = host.get("os_family", "Unknown")
        open_count  = host.get("open_port_count", 0)
        status      = host.get("status", "up")

        host_label  = f"🖥️ {ip}"
        if hostname:
            host_label += f"\n{hostname[:20]}"

        host_title = (
            f"<b style='color:#58a6ff'>{ip}</b><br>"
            + (f"Hostname: {hostname}<br>" if hostname else "")
            + f"OS: {os_family}<br>"
            f"Puertos abiertos: {open_count}<br>"
            f"Estado: {status}"
        )

        net.add_node(
            host_id_str,
            label=host_label,
            color=COLORS["host_up"] if status == "up" else COLORS["host_down"],
            size=22,
            font={"size": 11, "color": "#fafafa"},
            shape="box",
            title=host_title,
            borderWidth=2,
        )
        net.add_edge("root", host_id_str, color=COLORS["edge"], width=1.5)

        # ── Nodos de puertos ──────────────────────────────────────────────
        ports = get_ports_for_host(host["id"], only_open=True)

        for port in ports:
            pnum     = port["port_number"]
            proto    = port["protocol"]
            service  = port.get("service_name", "")
            product  = port.get("service_product", "")
            version  = port.get("service_version", "")
            vuln_cnt = port.get("vuln_count", 0)
            max_cvss = port.get("max_cvss") or 0
            cves     = port.get("cves") or ""

            cat = _port_category(pnum)

            # Aplicar filtro de visualización
            if filter_mode == "web"   and cat != "web":
                continue
            if filter_mode == "infra" and cat != "infra":
                continue
            if filter_mode == "db"    and cat != "db":
                continue

            port_node_id = f"port_{host['id']}_{pnum}_{proto}"
            port_label   = f"{pnum}/{proto}\n{service[:10] if service else '?'}"

            # Icono según servicio
            icon = ""
            if pnum in WEB_PORTS:
                icon = "🌐"
            elif pnum == 22:
                icon = "🔐"
            elif pnum in {445, 139}:
                icon = "📁"
            elif pnum == 3389:
                icon = "🖥️"
            elif pnum in DB_PORTS:
                icon = "🗄️"
            elif pnum in {21, 20}:
                icon = "📤"
            else:
                icon = "🔌"

            # Color borde por vulnerabilidades
            border_color = "#30363d"
            if max_cvss >= 9.0:
                border_color = "#ff0000"
            elif max_cvss >= 7.0:
                border_color = "#ff8800"
            elif max_cvss >= 4.0:
                border_color = "#ffff00"

            port_title = (
                f"<b style='color:#ffa657'>{icon} Puerto {pnum}/{proto}</b><br>"
                f"Servicio: <b>{service}</b><br>"
                + (f"Producto: {product} {version}<br>" if product else "")
                + f"Categoría: {cat}<br>"
                + (f"<span style='color:#ff8800'>⚠️ CVEs: {vuln_cnt} (CVSS max: {max_cvss:.1f})</span><br>"
                   if vuln_cnt > 0 else "Sin vulnerabilidades registradas<br>")
                + (f"IDs: {cves[:80]}" if cves else "")
            )

            net.add_node(
                port_node_id,
                label=f"{icon}\n{pnum}",
                size=14,
                font={"size": 10, "color": "#fafafa"},
                shape="ellipse",
                title=port_title,
                borderWidth=2 if vuln_cnt == 0 else 3,
                borderWidthSelected=4,
                color={
                    "background": _port_color(pnum),
                    "border":     border_color,
                    "highlight":  {"background": _port_color(pnum), "border": "#00ff00"},
                },
            )


            edge_color = COLORS["edge_web"] if cat == "web" else \
                         COLORS["edge_infra"] if cat == "infra" else COLORS["edge"]

            net.add_edge(
                host_id_str, port_node_id,
                color=edge_color,
                width=1.2,
            )

    # Generar HTML
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".html", delete=False, encoding="utf-8"
    ) as f:
        net.save_graph(f.name)
        html_content = Path(f.name).read_text(encoding="utf-8")
        os.unlink(f.name)

    return html_content


# ── Panel de detalle de host/puerto ───────────────────────────────────────────

def _render_host_detail(host: dict):
    """Renderiza el panel de detalle de un host con sus puertos y vulns."""

    os_accuracy = host.get("os_accuracy", 0)
    st.markdown(f"""
    <div style="background:#161b22; border:1px solid #30363d; border-radius:8px;
                padding:1rem 1.2rem; margin-bottom:1rem;">
        <div style="font-family:'JetBrains Mono',monospace; color:#58a6ff;
                    font-size:1rem; font-weight:700;">
            🖥️ {host['ip_address']}
            {f"&nbsp;·&nbsp;<span style='color:#8b949e;font-size:0.8rem'>{host['hostname']}</span>"
             if host.get('hostname') else ''}
        </div>
        <div style="font-family:'Inter',sans-serif; color:#8b949e;
                    font-size:0.82rem; margin-top:0.4rem; line-height:1.8;">
            <b style='color:#fafafa'>OS:</b> {host.get('os_detail','Unknown')}
            &nbsp;·&nbsp; <b style='color:#fafafa'>Familia:</b> {host.get('os_family','Unknown')}
            &nbsp;·&nbsp; <b style='color:#fafafa'>Precisión:</b> {os_accuracy}%<br>
            <b style='color:#fafafa'>MAC:</b> {host.get('mac_address','—')}
            &nbsp;·&nbsp; <b style='color:#fafafa'>Perfil:</b> {host.get('scan_profile','—')}
            &nbsp;·&nbsp; <b style='color:#fafafa'>Último scan:</b> {host.get('last_seen','—')[:16].replace('T',' ')}
        </div>
    </div>
    """, unsafe_allow_html=True)

    ports = get_ports_for_host(host["id"])
    if not ports:
        st.info(t("No ports recorded for this host.", "Sin puertos registrados para este host."))
        return

    # Tabs: Puertos · Vulnerabilidades · Notas
    tab_ports, tab_vulns, tab_scripts = st.tabs([
        ft(f"🔌 Ports ({len(ports)})", f"🔌 Puertos ({len(ports)})"),
        t("⚠️ Vulnerabilities", "⚠️ Vulnerabilidades"),
        t("📜 NSE Scripts", "📜 Scripts NSE"),
    ])

    with tab_ports:
        df = pd.DataFrame([{
            t("Port", "Puerto"):   p["port_number"],
            "Proto":    p["protocol"],
            t("State", "Estado"):   p["state"],
            t("Service", "Servicio"): p.get("service_name",""),
            t("Product", "Producto"): f"{p.get('service_product','')} {p.get('service_version','')}".strip(),
            "Tunnel":   p.get("tunnel",""),
            "CVEs":     p.get("vuln_count", 0),
            "CVSS Max": p.get("max_cvss") or 0,
        } for p in ports])

        # Colorear filas por CVSS
        def highlight_cvss(row):
            cvss = row["CVSS Max"]
            if cvss >= 9.0:
                return ["background-color:#ff000022"] * len(row)
            elif cvss >= 7.0:
                return ["background-color:#ff880022"] * len(row)
            elif cvss >= 4.0:
                return ["background-color:#ffff0011"] * len(row)
            return [""] * len(row)

        st.dataframe(
            df.style.apply(highlight_cvss, axis=1),
            use_container_width=True,
            hide_index=True,
        )

    with tab_vulns:
        _render_vulns_for_host(host["id"], ports)

    with tab_scripts:
        _render_scripts_for_host(ports)


def _render_vulns_for_host(host_id: int, ports: list):
    """Muestra todas las vulnerabilidades de los puertos del host."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("""
            SELECT v.*, p.port_number, p.protocol, p.service_name
            FROM vulnerabilities v
            JOIN ports p ON p.id = v.port_id
            WHERE p.host_id = ?
            ORDER BY v.cvss_score DESC
        """, (host_id,))
        vulns = [dict(r) for r in cur.fetchall()]
        conn.close()
    except Exception as e:
        st.error(f"Error al leer vulnerabilidades: `{e}`")
        return

    if not vulns:
        st.info(t("No vulnerabilities recorded. Add findings manually or run NSE scripts.", "Sin vulnerabilidades registradas. Añade hallazgos manualmente o ejecuta scripts NSE."))
        return

    for v in vulns:
        sev_icon  = _severity_icon(v["severity"])
        sev_color = _severity_color(v["severity"])
        with st.expander(
            f"{sev_icon} [{v['severity'].upper()}] {v['title']} "
            f"— Puerto {v['port_number']}/{v['protocol']}  "
            f"{'· ' + v['cve_id'] if v['cve_id'] else ''}",
            expanded=(v["cvss_score"] >= 7.0),
        ):
            col1, col2 = st.columns([3, 1])
            with col1:
                st.markdown(f"**Descripción:** {v['description'] or '—'}")
                if v.get("ref_urls"):
                    st.markdown("**Referencias:**")
                    for url in v["ref_urls"].split("\n"):
                        if url.strip():
                            st.markdown(f"- {url.strip()}")
            with col2:
                st.metric("CVSS", f"{v['cvss_score']:.1f}")
                st.caption(f"Fuente: {v['source']}")
                if v["confirmed"]:
                    st.success(t("✅ Confirmed / Exploited", "✅ Confirmado / Explotado"))
                else:
                    st.warning(t("🔍 Unconfirmed", "🔍 Sin confirmar"))


def _render_scripts_for_host(ports: list):
    """Muestra los outputs de scripts NSE por puerto."""
    has_scripts = False
    for p in ports:
        blob = p.get("script_output", "")
        if not blob:
            continue
        try:
            scripts = json.loads(blob)
            if not scripts:
                continue
            has_scripts = True
            st.markdown(
                f"**`{p['port_number']}/{p['protocol']}`** "
                f"— {p.get('service_name','')} {p.get('service_product','')}"
            )
            for script_id, output in scripts.items():
                with st.expander(f"📜 {script_id}", expanded=False):
                    st.code(output, language="text")
        except (json.JSONDecodeError, TypeError):
            continue

    if not has_scripts:
        st.info(
            t("No NSE script output. Run a scan with ", "Sin output de scripts NSE. Ejecuta un escaneo con perfil ") +
            t("**Exhaustive** profile (`-sC`) to capture scripts.", "**Exhaustivo** (`-sC`) para capturar scripts."),
        )


# ── Fallback: DataFrame cuando Pyvis falla ────────────────────────────────────

def _render_dataframe_fallback(hosts: list, engagement_id: int):
    """Renderiza la vista tabular como fallback cuando Pyvis no funciona."""
    st.warning(
        t("⚠️ Interactive graph failed to render. ", "⚠️ El grafo interactivo no pudo renderizarse. ") +
        t("Showing tabular view as fallback.", "Mostrando vista tabular como alternativa."),
        icon="📊",
    )

    all_rows = []
    for host in hosts:
        ports = get_ports_for_host(host["id"], only_open=True)
        if not ports:
            all_rows.append({
                "IP":       host["ip_address"],
                "Hostname": host.get("hostname",""),
                "OS":       host.get("os_family","Unknown"),
                t("Port", "Puerto"):   "—",
                t("Service", "Servicio"): "—",
                t("Version", "Versión"):  "—",
                t("Category", "Categoría"):"—",
            })
        for p in ports:
            all_rows.append({
                "IP":       host["ip_address"],
                "Hostname": host.get("hostname",""),
                "OS":       host.get("os_family","Unknown"),
                t("Port", "Puerto"):   f"{p['port_number']}/{p['protocol']}",
                t("Service", "Servicio"): p.get("service_name",""),
                t("Version", "Versión"):  f"{p.get('service_product','')} {p.get('service_version','')}".strip(),
                t("Category", "Categoría"):_port_category(p["port_number"]),
            })

    if all_rows:
        st.dataframe(pd.DataFrame(all_rows), use_container_width=True, hide_index=True)


# ── Leyenda del grafo ─────────────────────────────────────────────────────────

def _render_legend():
    st.markdown("""
    <div style="display:flex; gap:12px; flex-wrap:wrap; align-items:center;
                padding:0.6rem 1rem; background:#161b22; border-radius:6px;
                border:1px solid #30363d; font-family:'JetBrains Mono',monospace;
                font-size:0.72rem;">
        <span><span style="color:#00ff00">◆</span> Target/Red</span>
        <span><span style="color:#58a6ff">■</span> Host</span>
        <span><span style="color:#ffa657">●</span> Puerto Web</span>
        <span><span style="color:#ff7b72">●</span> Puerto Infra</span>
        <span><span style="color:#bc8cff">●</span> Puerto DB</span>
        <span><span style="color:#8b949e">●</span> Otro</span>
        <span style="color:#8b949e">|</span>
        <span><span style="color:#ff0000">▣</span> CVSS≥9</span>
        <span><span style="color:#ff8800">▣</span> CVSS≥7</span>
        <span><span style="color:#ffff00">▣</span> CVSS≥4</span>
    </div>
    """, unsafe_allow_html=True)


# ── Panel de adición manual de vulnerabilidad ─────────────────────────────────

def _render_add_vuln_form(host_id: int, ports: list):
    """Formulario para registrar un hallazgo manualmente."""
    with st.expander(t("➕ Register Vulnerability Manually", "➕ Registrar Vulnerabilidad Manualmente"), expanded=False):
        if not ports:
            st.warning(t("This host has no recorded ports.", "Este host no tiene puertos registrados."))
            return

        port_opts = {
            f"{p['port_number']}/{p['protocol']} ({p.get('service_name','?')})": p["id"]
            for p in ports
        }

        col1, col2 = st.columns(2)
        with col1:
            sel_port_label = st.selectbox(t("Affected Port", "Puerto afectado"), options=list(port_opts.keys()), key=f"vuln_port_{host_id}")
            cve_id   = st.text_input("CVE ID", placeholder="CVE-2024-1234", key=f"cve_{host_id}")
            title    = st.text_input(t("Finding Title", "Título del hallazgo"), placeholder="Apache RCE via mod_cgi", key=f"vtitle_{host_id}")
            severity = st.selectbox(t("Severity", "Severidad"), ["critical","high","medium","low","info"], key=f"vsev_{host_id}")
        with col2:
            cvss     = st.number_input("CVSS Score", min_value=0.0, max_value=10.0, step=0.1, key=f"vcvss_{host_id}")
            source   = st.selectbox(t("Source", "Fuente"), ["manual","nse","external"], key=f"vsrc_{host_id}")
            confirmed= st.checkbox(t("Confirmed/Exploited?", "¿Confirmado/Explotado?"), key=f"vconf_{host_id}")
            desc     = st.text_area(t("Description", "Descripción"), height=80, key=f"vdesc_{host_id}")

        refs = st.text_input(t("References (URLs separated by Enter)", "Referencias (URLs separadas por Enter)"), key=f"vrefs_{host_id}")

        if st.button(t("💾 Save Finding", "💾 Guardar Hallazgo"), key=f"vsave_{host_id}", use_container_width=True):
            if not title.strip():
                st.error(t("Title is required.", "El título es obligatorio."))
                return
            try:
                port_id = port_opts[sel_port_label]
                conn = get_connection()
                conn.execute("""
                    INSERT INTO vulnerabilities
                        (port_id, cve_id, title, description, cvss_score,
                         severity, ref_urls, source, confirmed)
                    VALUES (?,?,?,?,?,?,?,?,?)
                """, (port_id, cve_id.strip(), title.strip(), desc.strip(),
                      cvss, severity, refs.strip(), source, int(confirmed)))
                conn.commit()
                conn.close()
                st.success(f"✅ Vulnerabilidad **{title}** registrada.")
                st.rerun()
            except Exception as ex:
                st.error(f"Error al guardar: `{ex}`")


# ── Render principal ──────────────────────────────────────────────────────────

def render():
    from modules.lang_utils import t

    # ── Header ────────────────────────────────────────────────────────────
    st.markdown(f"""
    <h1 style="font-family:'JetBrains Mono',monospace; color:#00ff00;
               font-size:1.8rem; margin-bottom:0.2rem;">
        {t("🗺️ Engagement Map", "🗺️ Mapa de Engagement")}
    </h1>
    <p style="color:#8b949e; font-family:'Inter',sans-serif; margin-top:0;">
        {t("Tactical visualization of the target network. Interactive nodes with detailed services and vulnerabilities.", "Visualización táctica de la red objetivo. Nodos interactivos con detalle de servicios y vulnerabilidades.")}
    </p>
    <hr>
    """, unsafe_allow_html=True)

    # ── KPIs globales ─────────────────────────────────────────────────────
    stats = get_summary_stats()

    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric(t("🖥️ Hosts", "🖥️ Hosts"),       stats.get("total_hosts", 0))
    k2.metric(t("🔌 Open Ports", "🔌 Puertos Open"), stats.get("open_ports", 0))
    k3.metric(t("🌐 Web Ports", "🌐 Puertos Web"),  stats.get("web_ports", 0))
    k4.metric(t("⚠️ Total Vulns", "⚠️ Vulns Total"),  stats.get("total_vulns", 0))
    k5.metric(t("🔴 Critical", "🔴 Críticas"),     stats.get("critical_vulns", 0))
    k6.metric(t("📋 Scans", "📋 Escaneos"),     stats.get("total_scans", 0))

    st.divider()

    # ── Verificar si hay datos ─────────────────────────────────────────────
    engagements = list_engagements()
    if not engagements:
        st.info(
            t("ℹ️ **No engagement data recorded.**\n\n", "ℹ️ **No hay datos de asedio registrados.**\n\n") +
            t("Go to **📡 Infrastructure Scan** to run your first Nmap ", "Ve a **📡 Escaneo de Infraestructura** para ejecutar tu primer Nmap ") +
            t("and populate the map automatically.", "y poblar el mapa automáticamente."),
            icon="🗺️",
        )
        return

    # ── Selector de Engagement ────────────────────────────────────────────
    col_eng, col_filter, col_opts = st.columns([2, 2, 2])

    with col_eng:
        eng_options = {
            f"{e['name']}  [{e['target']}]  ({e['host_count']} hosts)": e
            for e in engagements
        }
        sel_eng_key = st.selectbox(
            "Engagement",
            options=list(eng_options.keys()),
            key="dashboard_engagement",
        )
        selected_eng = eng_options[sel_eng_key]
        engagement_id = selected_eng["id"]

    with col_filter:
        filter_mode = st.radio(
            t("Filter ports", t("Filter ports", "Filtrar puertos")),
            options=["all", "web", "infra", "db"],
            format_func=lambda x: {
                "all":   t("🔌 All", t("🔌 All", "🔌 Todos")),
                "web":   t(t("🌐 Web (80,443,8080…)", "🌐 Web (80,443,8080…)"), t("🌐 Web (80,443,8080…)", "🌐 Web (80,443,8080…)")),
                "infra": t(t("🔒 Infra (22,445,3389…)", "🔒 Infra (22,445,3389…)"), t("🔒 Infra (22,445,3389…)", "🔒 Infra (22,445,3389…)")),
                "db":    t("🗄️ Databases", t("🗄️ Databases", "🗄️ Bases de datos")),
            }[x],
            horizontal=True,
            key="graph_filter",
        )

    with col_opts:
        show_closed = st.checkbox(t("Show closed/filtered ports", "Mostrar puertos cerrados/filtered"), value=False, key="show_closed")
        show_detail = st.checkbox(t("Show details panel", "Panel de detalle visible"), value=True, key="show_detail")

    # ── Cargar hosts del engagement ────────────────────────────────────────
    hosts = get_hosts_for_engagement(engagement_id)

    if not hosts:
        st.warning(
            f"⚠️ El engagement **{selected_eng['name']}** no tiene hosts registrados.\n\n"
            "Ejecuta un escaneo Nmap en **📡 Escaneo de Infraestructura** seleccionando este engagement.",
            icon="📡",
        )
        return

    # Stats del engagement seleccionado
    eng_stats = get_summary_stats(engagement_id)
    e1, e2, e3, e4 = st.columns(4)
    e1.metric(t("Live Hosts", "Hosts vivos"),     eng_stats.get("total_hosts", 0))
    e2.metric(t("Open Ports", "Puertos abiertos"),eng_stats.get("open_ports", 0))
    e3.metric(t("Web Ports", "Puertos web"),     eng_stats.get("web_ports", 0))
    e4.metric(t("Web Findings", "Hallazgos web"),   eng_stats.get("total_web_findings", 0))

    st.divider()

    # ── Layout: Grafo + Panel de Detalle ──────────────────────────────────
    if show_detail:
        col_graph, col_detail = st.columns([3, 2])
    else:
        col_graph = st.container()
        col_detail = None

    with col_graph:
        st.markdown(t("### 🕸️ Network Graph", "### 🕸️ Grafo de Red"))
        _render_legend()
        st.caption(
            t(f"💡 Hover over nodes to see details · {len(hosts)} hosts · Filter: **{filter_mode}**", 
              f"💡 Hover sobre nodos para ver detalles · {len(hosts)} hosts · Filtro: **{filter_mode}**")
        )

        try:
            graph_html = _build_pyvis_graph(
                hosts=hosts,
                filter_mode=filter_mode,
                engagement_target=selected_eng["target"],
            )
            # Inyectar el HTML del grafo en un componente Streamlit
            st.components.v1.html(graph_html, height=600, scrolling=False)

        except ImportError:
            st.error(
                "❌ **Pyvis no está instalado.**\n\n"
                "```bash\npip3 install pyvis --break-system-packages\n```"
            )
            _render_dataframe_fallback(hosts, engagement_id)

        except Exception as pyvis_err:
            # Fallback garantizado
            _render_dataframe_fallback(hosts, engagement_id)
            with st.expander("🔍 Detalle del error de renderizado", expanded=False):
                st.code(f"{type(pyvis_err).__name__}: {pyvis_err}", language="text")

    # ── Panel de Detalle ──────────────────────────────────────────────────
    if show_detail and col_detail:
        with col_detail:
            st.markdown("### 🔍 Panel de Detalle")

            host_options = {
                f"{h['ip_address']}  ({h.get('hostname') or 'sin hostname'})  "
                f"[{h.get('open_port_count',0)} puertos]": h
                for h in hosts
            }

            sel_host_key = st.selectbox(
                t("Select host", "Seleccionar host"),
                options=list(host_options.keys()),
                key="detail_host_selector",
            )
            selected_host = host_options[sel_host_key]

            _render_host_detail(selected_host)

            # Formulario para añadir vulns manualmente
            ports_of_host = get_ports_for_host(selected_host["id"])
            _render_add_vuln_form(selected_host["id"], ports_of_host)

    st.divider()

    # ── Tabla resumen de todos los hosts ──────────────────────────────────
    with st.expander(t("📊 Summary Table — All Hosts", "📊 Tabla Resumen — Todos los Hosts"), expanded=False):
        rows = []
        for h in hosts:
            ports = get_ports_for_host(h["id"], only_open=True)
            web_p  = [p for p in ports if p["port_number"] in WEB_PORTS]
            infra_p= [p for p in ports if p["port_number"] in INFRA_PORTS]
            rows.append({
                "IP":            h["ip_address"],
                "Hostname":      h.get("hostname",""),
                "OS":            h.get("os_family","Unknown"),
                "OS Detail":     h.get("os_detail","")[:40],
                "Open Ports":    h.get("open_port_count",0),
                "Web Ports":     len(web_p),
                "Infra Ports":   len(infra_p),
                t("Last Scan", "Último Scan"):   h.get("last_seen","")[:10],
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # ── Exportar datos ────────────────────────────────────────────────────
    with st.expander(t("💾 Export Engagement Data", "💾 Exportar Datos del Engagement"), expanded=False):
        col_e1, col_e2 = st.columns(2)

        with col_e1:
            # CSV de hosts + puertos
            all_export_rows = []
            for h in hosts:
                for p in get_ports_for_host(h["id"]):
                    all_export_rows.append({
                        "IP":           h["ip_address"],
                        "Hostname":     h.get("hostname",""),
                        "OS":           h.get("os_detail",""),
                        "Port":         p["port_number"],
                        "Protocol":     p["protocol"],
                        "State":        p["state"],
                        "Service":      p.get("service_name",""),
                        "Product":      p.get("service_product",""),
                        "Version":      p.get("service_version",""),
                        "CVE Count":    p.get("vuln_count",0),
                    })
            if all_export_rows:
                csv_data = pd.DataFrame(all_export_rows).to_csv(index=False)
                st.download_button(
                    label=t("⬇️ Download CSV (Hosts + Ports)", "⬇️ Descargar CSV (Hosts + Puertos)"),
                    data=csv_data,
                    file_name=f"siege_mapper_{selected_eng['name'].replace(' ','_')}_hosts.csv",
                    mime="text/csv",
                    use_container_width=True,
                )

        with col_e2:
            # JSON completo
            export_json = {
                "engagement": selected_eng,
                "stats":      eng_stats,
                "hosts": [
                    {
                        **{k: h[k] for k in h if k not in ("id","engagement_id")},
                        "ports": [
                            {k: p[k] for k in p if k not in ("id","host_id")}
                            for p in get_ports_for_host(h["id"])
                        ],
                    }
                    for h in hosts
                ],
            }
            st.download_button(
                label=t("⬇️ Download JSON (Full)", "⬇️ Descargar JSON (Completo)"),
                data=json.dumps(export_json, indent=2, default=str),
                file_name=f"siege_mapper_{selected_eng['name'].replace(' ','_')}_full.json",
                mime="application/json",
                use_container_width=True,
            )
