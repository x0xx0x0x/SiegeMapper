"""
modules/report.py
=================
Módulo 5: 📄 Timeline & Reportes

Flujo:
  1. Timeline global cronológico del engagement (scans, web_enum, hallazgos manuales).
  2. Tablas detalladas listas para reportar (Hallazgos Críticos/Altos, Puertos expuestos).
  3. Exportación simplificada a Markdown/CSV enfocada en la redacción de informes.
"""

import streamlit as st
import pandas as pd
from datetime import datetime
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from database import (
    get_connection,
    list_engagements,
    get_summary_stats,
)

def _get_engagement_timeline(engagement_id: int) -> list[dict]:
    """Obtiene un timeline cronológico de eventos para un engagement."""
    events = []
    try:
        conn = get_connection()
        conn.row_factory = None # For tuple unpacking if needed, but we use dicts below mostly. We'll stick to dict rows.
        
        # 1. Scans de Nmap
        cur = conn.cursor()
        cur.execute("""
            SELECT 'Scan Nmap' as type, start_time as time, 
                   command as detail, 
                   'Hosts vivos: ' || hosts_up as extra
            FROM scans
            WHERE engagement_id = ?
        """, (engagement_id,))
        for r in cur.fetchall():
            events.append({"type": r[0], "time": r[1], "detail": r[2], "extra": r[3], "icon": "📡"})

        # 2. Web Enum
        cur.execute("""
            SELECT 'Web Recon' as type, we.discovered_at as time, 
                   we.tool_used || ' (' || we.enum_type || ')' as detail,
                   we.http_status || ' ' || we.url || we.path as extra
            FROM web_enum we
            JOIN hosts h ON h.id = we.host_id
            WHERE h.engagement_id = ?
        """, (engagement_id,))
        for r in cur.fetchall():
            events.append({"type": r[0], "time": r[1], "detail": r[2], "extra": r[3], "icon": "🕸️"})

        # 3. Vulnerabilities / Findings
        cur.execute("""
            SELECT 'Hallazgo' as type, v.discovered_at as time,
                   '[' || v.severity || '] ' || v.title as detail,
                   'CVSS: ' || v.cvss_score || ' - ' || h.ip_address || ':' || p.port_number as extra
            FROM vulnerabilities v
            JOIN ports p ON p.id = v.port_id
            JOIN hosts h ON h.id = p.host_id
            WHERE h.engagement_id = ?
        """, (engagement_id,))
        for r in cur.fetchall():
            events.append({"type": r[0], "time": r[1], "detail": r[2], "extra": r[3], "icon": "⚠️"})

        conn.close()
    except Exception as e:
        st.error(f"Error cargando timeline: {e}")

    # Ordenar por tiempo descendente
    events.sort(key=lambda x: x["time"] if x["time"] else "", reverse=True)
    return events


def _get_critical_findings(engagement_id: int) -> pd.DataFrame:
    try:
        conn = get_connection()
        query = """
            SELECT h.ip_address as IP, p.port_number as Puerto, p.protocol as Proto,
                   v.severity as Severidad, v.cvss_score as CVSS, v.title as Título,
                   v.cve_id as CVE, v.confirmed as Confirmado
            FROM vulnerabilities v
            JOIN ports p ON p.id = v.port_id
            JOIN hosts h ON h.id = p.host_id
            WHERE h.engagement_id = ? AND v.cvss_score >= 7.0
            ORDER BY v.cvss_score DESC
        """
        df = pd.read_sql_query(query, conn, params=(engagement_id,))
        conn.close()
        
        # Formatear Confirmado
        if 'Confirmado' in df.columns:
            df['Confirmado'] = df['Confirmado'].apply(lambda x: '✅ Sí' if x else '❌ No')
        return df
    except Exception:
        return pd.DataFrame()

def render():
    from modules.lang_utils import t

    st.markdown(f"""
    <h1 style="font-family:'JetBrains Mono',monospace; color:#00ff00;
               font-size:1.8rem; margin-bottom:0.2rem;">
        {t("📄 Timeline & Reports", "📄 Timeline & Reportes")}
    </h1>
    <p style="color:#8b949e; font-family:'Inter',sans-serif; margin-top:0;">
        {t("Chronological view of the audit and generation of extracts for the final report.", "Vista cronológica de la auditoría y generación de extractos para el informe final.")}
    </p>
    <hr>
    """, unsafe_allow_html=True)

    engagements = list_engagements()
    if not engagements:
        st.info(t("No engagements registered.", "No hay engagements registrados."))
        return

    eng_map = {f"{e['name']}  [{e['target']}]": e for e in engagements}
    sel_eng_key = st.selectbox(t("Select Engagement", "Seleccionar Engagement"), list(eng_map.keys()), key="report_eng")
    selected_eng = eng_map[sel_eng_key]
    eng_id = selected_eng["id"]

    tab_timeline, tab_findings, tab_export = st.tabs([
        t("⏱️ Timeline", "⏱️ Timeline"), 
        t("🔴 Critical Findings", "🔴 Hallazgos Críticos"), 
        t("📤 Export Markdown", "📤 Exportar Markdown")
    ])

    with tab_timeline:
        st.markdown(t("### Action History", "### Historial de Acciones"))
        events = _get_engagement_timeline(eng_id)
        if not events:
            st.info(t("No events registered for this engagement.", "No hay eventos registrados para este engagement."))
        else:
            for ev in events:
                time_str = ev['time'][:16].replace('T', ' ') if ev['time'] else 'Desconocido'
                st.markdown(f"""
                <div style="border-left: 2px solid #30363d; padding-left: 15px; margin-bottom: 15px;">
                    <span style="color: #8b949e; font-family: 'JetBrains Mono', monospace; font-size: 0.8rem;">{time_str}</span><br>
                    <strong>{ev['icon']} {ev['type']}</strong>: {ev['detail']}<br>
                    <span style="color: #58a6ff; font-size: 0.9rem;">{ev['extra']}</span>
                </div>
                """, unsafe_allow_html=True)

    with tab_findings:
        st.markdown(t("### High and Critical Vulnerabilities (CVSS ≥ 7.0)", "### Vulnerabilidades Altas y Críticas (CVSS ≥ 7.0)"))
        df_crit = _get_critical_findings(eng_id)
        if df_crit.empty:
            st.success(t("No high or critical vulnerabilities found for this engagement.", "No se encontraron vulnerabilidades altas o críticas para este engagement."))
        else:
            def highlight_severity(val):
                color = '#ff0000' if val == 'critical' else '#ff8800' if val == 'high' else ''
                return f'color: {color}' if color else ''
            
            st.dataframe(
                df_crit.style.map(highlight_severity, subset=['Severidad']),
                use_container_width=True, 
                hide_index=True
            )
            
            csv = df_crit.to_csv(index=False)
            st.download_button(
                "⬇️ Exportar CSV Críticos",
                data=csv,
                file_name=f"criticos_{selected_eng['name']}.csv",
                mime="text/csv"
            )

    with tab_export:
        st.markdown("### Extracto Markdown para Informe")
        stats = get_summary_stats(eng_id)
        
        md_report = f"# Resumen Ejecutivo: {selected_eng['name']}\n\n"
        md_report += f"**Target:** `{selected_eng['target']}`\n\n"
        md_report += "## Estadísticas Generales\n\n"
        md_report += f"- **Hosts Vivos:** {stats.get('total_hosts', 0)}\n"
        md_report += f"- **Puertos Abiertos:** {stats.get('open_ports', 0)}\n"
        md_report += f"- **Servicios Web:** {stats.get('web_ports', 0)}\n"
        md_report += f"- **Vulnerabilidades Totales:** {stats.get('total_vulns', 0)}\n"
        md_report += f"  - Críticas: {stats.get('critical_vulns', 0)}\n"
        md_report += f"  - Altas: {stats.get('high_vulns', 0)}\n\n"
        
        md_report += "## Hallazgos Críticos Destacados\n\n"
        df_crit = _get_critical_findings(eng_id)
        if df_crit.empty:
            md_report += "*Ninguno registrado.*\n"
        else:
            for idx, row in df_crit.iterrows():
                md_report += f"### {row['Título']}\n"
                md_report += f"- **Host:** {row['IP']}:{row['Puerto']}\n"
                md_report += f"- **Severidad:** {row['Severidad'].upper()} (CVSS: {row['CVSS']})\n"
                md_report += f"- **CVE:** {row['CVE'] if row['CVE'] else 'N/A'}\n\n"

        st.text_area(t("Copy this markdown to your reporting tool", "Copia este markdown a tu herramienta de informes"), md_report, height=400)
        
        st.download_button(
            t("⬇️ Download Base Report (.md)", "⬇️ Descargar Reporte Base (.md)"),
            data=md_report,
            file_name=f"reporte_base_{selected_eng['name']}.md",
            mime="text/markdown"
        )
