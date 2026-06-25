"""
modules/web_recon.py
====================
Módulo 3: 🕸️ Reconocimiento Web — VHosts, Subdominios & Fuzzing

Modos:
  - dir:       Fuzzing de directorios/archivos con ffuf
  - file:      Fuzzing de archivos con extensiones con ffuf
  - subdomain: Enumeración de subdominios con gobuster dns
  - vhost:     Descubrimiento de Virtual Hosts con gobuster vhost
              (inyecta Host: FUZZ.dominio.com)

Flujo:
  1. Seleccionar engagement y host objetivo
  2. Elegir modo + herramienta + wordlist (del catálogo de SecLists)
  3. Ejecutar tool vía subprocess capturando JSON de salida
  4. Parsear resultados → persistir en web_enum de SQLite
  5. Tabla interactiva filtrable por código HTTP y tamaño

Manejo de errores:
  - Herramienta no en PATH          → st.error + instrucciones
  - Wordlist no existe              → st.warning, bloquea ejecución
  - Target inalcanzable/rate limit  → st.error descriptivo
  - Sin resultados                  → st.info informativo
  - JSON malformado                 → st.warning + muestra raw
"""

import os
import re
import json
import uuid
import shutil
import subprocess
import tempfile
import time
import select
from pathlib import Path

import streamlit as st
import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from database import (
    get_connection,
    list_engagements,
    get_hosts_for_engagement,
    get_ports_for_host,
    insert_web_finding,
)
from modules.wordlists import (
    get_wordlists_for_type,
    is_seclists_available,
    get_seclists_root,
)

# ── Constantes ────────────────────────────────────────────────────────────────
BASE_DIR  = Path(__file__).parent.parent
SCANS_DIR = BASE_DIR / "scans" / "json"
SCANS_DIR.mkdir(parents=True, exist_ok=True)

# Regex de validación
URL_RE = re.compile(
    r"^https?://(?:[a-zA-Z0-9\-\.]+|\d{1,3}(?:\.\d{1,3}){3})(:\d+)?"
    r"(?:/[^\s]*)?$"
)
DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

# Códigos HTTP de interés
HTTP_STATUS_GROUPS = {
    "✅ 2xx (OK)":           list(range(200, 300)),
    "↩️ 3xx (Redirect)":    list(range(300, 400)),
    "🔒 401 (Auth req.)":   [401],
    "🚫 403 (Forbidden)":   [403],
    "💣 500 (Server Err.)": list(range(500, 600)),
}

STATUS_COLOR = {
    200: "#00ff00", 201: "#00ff00", 204: "#00ff00",
    301: "#ffa657", 302: "#ffa657", 307: "#ffa657",
    401: "#ff8800", 403: "#ff4444",
    404: "#484f58", 500: "#ff0000",
}


# ─────────────────────────────────────────────────────────────────────────────
# Parsers de salida
# ─────────────────────────────────────────────────────────────────────────────

def _parse_ffuf_json(json_path: str) -> list[dict]:
    """
    Parsea el JSON de ffuf (-of json).
    Retorna lista de dicts normalizados.
    """
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    results = data.get("results", [])
    parsed = []
    for r in results:
        url      = r.get("url", "")
        path_part = r.get("input", {}).get("FUZZ", "")
        status   = int(r.get("status", 0))
        length   = int(r.get("length", 0))
        words    = int(r.get("words", 0))
        lines    = int(r.get("lines", 0))
        redirect = r.get("redirectlocation", "")

        parsed.append({
            "url":           url,
            "path":          f"/{path_part}" if path_part and not path_part.startswith("/") else path_part,
            "http_status":   status,
            "response_size": length,
            "words":         words,
            "lines":         lines,
            "redirect_url":  redirect,
        })
    return parsed


def _parse_gobuster_dns(output: str, domain: str) -> list[dict]:
    """
    Parsea la salida de texto de gobuster dns.
    Formato de línea: 'Found: sub.domain.com'
    """
    results = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Found:"):
            sub = line.replace("Found:", "").strip()
            results.append({
                "url":           f"http://{sub}",
                "path":          sub,
                "http_status":   0,   # DNS no retorna HTTP status
                "response_size": 0,
                "words":         0,
                "lines":         0,
                "redirect_url":  "",
            })
    return results


def _parse_gobuster_vhost(output: str, base_url: str) -> list[dict]:
    """
    Parsea la salida de texto de gobuster vhost.
    Formato: 'Found: dev.domain.com Status: 200 [Size: 4321]'
    """
    results = []
    pattern = re.compile(r"Found:\s+(\S+)\s+Status:\s+(\d+)\s+\[Size:\s+(\d+)\]", re.IGNORECASE)
    for line in output.splitlines():
        m = pattern.search(line)
        if m:
            vhost  = m.group(1)
            status = int(m.group(2))
            size   = int(m.group(3))
            results.append({
                "url":           f"{base_url}  [Host: {vhost}]",
                "path":          vhost,
                "http_status":   status,
                "response_size": size,
                "words":         0,
                "lines":         0,
                "redirect_url":  "",
            })
    return results


# ─────────────────────────────────────────────────────────────────────────────
# Constructores de comandos
# ─────────────────────────────────────────────────────────────────────────────

def _build_ffuf_cmd(
    tool_bin: str, url: str, wordlist_path: str,
    mode: str, threads: int, timeout: int,
    extra_headers: str, follow_redirect: bool,
    match_codes: str, filter_size: str,
    rate_limit: int, output_file: str,
    extensions: str = "",
) -> list[str]:
    """Construye el comando ffuf completo."""
    cmd = [
        tool_bin,
        "-u",   url,
        "-w",   wordlist_path,
        "-t",   str(threads),
        "-timeout", str(timeout),
        "-of",  "json",
        "-o",   output_file,
        "-noninteractive",
        "-v",
    ]

    if match_codes.strip():
        cmd += ["-mc", match_codes.strip()]

    if filter_size.strip():
        cmd += ["-fs", filter_size.strip()]

    if follow_redirect:
        cmd += ["-r"]

    if rate_limit > 0:
        cmd += ["-rate", str(rate_limit)]

    if extra_headers.strip():
        for header in extra_headers.strip().splitlines():
            if ":" in header:
                cmd += ["-H", header.strip()]

    if extensions.strip() and mode == "file":
        cmd += ["-e", extensions.strip()]

    return cmd


def _build_gobuster_dns_cmd(
    tool_bin: str, domain: str, wordlist_path: str,
    threads: int, resolver: str, output_file: str,
) -> list[str]:
    """Construye el comando gobuster dns completo."""
    cmd = [
        tool_bin, "dns",
        "--domain",   domain,
        "--wordlist", wordlist_path,
        "--threads",  str(threads),
        "--quiet",
        "--no-error",
        "--output",   output_file,
    ]
    if resolver.strip():
        cmd += ["--resolver", resolver.strip()]
    return cmd


def _build_gobuster_vhost_cmd(
    tool_bin: str, url: str, domain: str,
    wordlist_path: str, threads: int,
    filter_codes: str, output_file: str,
    no_tls: bool,
) -> list[str]:
    """Construye el comando gobuster vhost completo."""
    cmd = [
        tool_bin, "vhost",
        "--url",      url,
        "--wordlist", wordlist_path,
        "--threads",  str(threads),
        "--quiet",
        "--no-error",
        "--append-domain",
        "--output",   output_file,
    ]
    if no_tls:
        cmd += ["--no-tls-validation"]
    if filter_codes.strip():
        # gobuster vhost: --exclude-length o filtrar manualmente
        pass
    return cmd


# ─────────────────────────────────────────────────────────────────────────────
# Ejecución con feedback en tiempo real
# ─────────────────────────────────────────────────────────────────────────────

def _run_tool_realtime(
    cmd: list[str], timeout_secs: int,
    progress_bar, log_container,
) -> tuple[int, str, str]:
    """
    Ejecuta un subproceso mostrando stderr en tiempo real.

    Returns:
        (returncode, stdout_full, stderr_full)
    """
    stdout_lines = []
    stderr_lines = []

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    start = time.time()

    while True:
        elapsed = time.time() - start
        pct = min(int((elapsed / timeout_secs) * 90), 90)

        reads = [process.stdout, process.stderr]
        ready, _, _ = select.select(reads, [], [], 0.3)

        for stream in ready:
            line = stream.readline()
            if line:
                line = line.rstrip()
                if stream is process.stderr:
                    stderr_lines.append(line)
                    visible = [l for l in stderr_lines if l.strip()][-8:]
                    progress_bar.progress(pct, text=f"⚡ Ejecutando... {int(elapsed)}s")
                    log_container.code("\n".join(visible), language="bash")
                else:
                    stdout_lines.append(line)

        if process.poll() is not None:
            # Drenar pipes restantes
            for line in process.stdout:
                stdout_lines.append(line.rstrip())
            for line in process.stderr:
                stderr_lines.append(line.rstrip())
            break

        if elapsed > timeout_secs:
            process.kill()
            process.wait()
            raise TimeoutError(f"Timeout tras {timeout_secs}s")

    return (
        process.returncode,
        "\n".join(stdout_lines),
        "\n".join(stderr_lines),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Persistencia en DB
# ─────────────────────────────────────────────────────────────────────────────

def _persist_web_findings(
    host_id: int, port_id: int | None,
    findings: list[dict], tool_used: str,
    wordlist_path: str, scan_uuid: str,
    enum_type: str,
) -> int:
    """Inserta los hallazgos en web_enum. Retorna el número insertado."""
    count = 0
    for f in findings:
        result = insert_web_finding(
            host_id=host_id,
            port_id=port_id,
            enum_type=enum_type,
            url=f.get("url",""),
            path=f.get("path","/"),
            http_status=f.get("http_status",0),
            response_size=f.get("response_size",0),
            redirect_url=f.get("redirect_url",""),
            words=f.get("words",0),
            lines=f.get("lines",0),
            tool_used=tool_used,
            wordlist_used=wordlist_path,
            scan_id=scan_uuid,
        )
        if result:
            count += 1
    return count


# ─────────────────────────────────────────────────────────────────────────────
# UI — Tabla de resultados interactiva
# ─────────────────────────────────────────────────────────────────────────────

def _status_badge_html(code: int) -> str:
    color = STATUS_COLOR.get(code, "#8b949e")
    if 200 <= code < 300:
        icon = "✅"
    elif 300 <= code < 400:
        icon = "↩️"
    elif code == 401:
        icon = "🔒"
    elif code == 403:
        icon = "🚫"
    elif code == 404:
        icon = "❌"
    elif code >= 500:
        icon = "💣"
    else:
        icon = "❓"
    return f"{icon} {code}"


def _render_results_table(findings: list[dict], key_prefix: str = ""):
    """Tabla interactiva filtrable por código HTTP, tamaño y palabras."""
    if not findings:
        st.info("Sin resultados que mostrar con los filtros actuales.", icon="🔍")
        return

    df = pd.DataFrame(findings)

    # ── Filtros ────────────────────────────────────────────────────────────
    fc1, fc2, fc3, fc4 = st.columns(4)

    with fc1:
        all_codes = sorted(df["http_status"].unique().tolist())
        sel_codes = st.multiselect(
            t("Filter by HTTP code", "Filtrar por código HTTP"),
            options=all_codes,
            default=all_codes,
            format_func=lambda c: _status_badge_html(c),
            key=f"{key_prefix}_filter_codes",
        )

    with fc2:
        min_size = int(df["response_size"].min()) if len(df) > 0 else 0
        max_size = int(df["response_size"].max()) if len(df) > 0 else 0
        if min_size < max_size:
            size_range = st.slider(
                "Tamaño respuesta (bytes)",
                min_value=min_size,
                max_value=max_size,
                value=(min_size, max_size),
                key=f"{key_prefix}_filter_size",
            )
        else:
            size_range = (min_size, max_size)

    with fc3:
        search_term = st.text_input(
            "Buscar en path/URL",
            placeholder="admin, api, .php...",
            key=f"{key_prefix}_search",
        )

    with fc4:
        sort_by = st.selectbox(
            "Ordenar por",
            options=["http_status", "response_size", "words", "path"],
            key=f"{key_prefix}_sort",
        )
        sort_asc = st.checkbox("Ascendente", value=True, key=f"{key_prefix}_asc")

    # Aplicar filtros
    filtered = df[df["http_status"].isin(sel_codes)] if sel_codes else df
    filtered = filtered[
        (filtered["response_size"] >= size_range[0]) &
        (filtered["response_size"] <= size_range[1])
    ]
    if search_term.strip():
        mask = (
            filtered["path"].str.contains(search_term, case=False, na=False) |
            filtered["url"].str.contains(search_term, case=False, na=False)
        )
        filtered = filtered[mask]

    filtered = filtered.sort_values(by=sort_by, ascending=sort_asc)

    st.caption(f"Mostrando **{len(filtered)}** de **{len(df)}** hallazgos")

    # Tabla final
    display_cols = ["http_status", "path", "response_size", "words", "lines", "redirect_url"]
    available = [c for c in display_cols if c in filtered.columns]

    st.dataframe(
        filtered[available].rename(columns={
            "http_status":   "Código",
            "path":          "Path / Subdominio",
            "response_size": "Tamaño (B)",
            "words":         t("Words", "Palabras"),
            "lines":         t("Lines", "Líneas"),
            "redirect_url":  "Redirect",
        }),
        use_container_width=True,
        hide_index=True,
    )

    # Botón de exportación inline
    csv = filtered.to_csv(index=False)
    st.download_button(
        "⬇️ Exportar hallazgos (CSV)",
        data=csv,
        file_name=f"web_enum_{key_prefix}_{pd.Timestamp.now().strftime('%Y%m%d_%H%M')}.csv",
        mime="text/csv",
        key=f"{key_prefix}_export",
    )


# ─────────────────────────────────────────────────────────────────────────────
# UI — Historial de enumeraciones web
# ─────────────────────────────────────────────────────────────────────────────

def _render_web_history(engagement_id: int, host_id: int | None = None):
    """Tabla con hallazgos web previos del engagement/host."""
    try:
        conn = get_connection()
        cur  = conn.cursor()
        if host_id:
            cur.execute("""
                SELECT we.*, h.ip_address
                FROM web_enum we
                JOIN hosts h ON h.id = we.host_id
                WHERE we.host_id = ?
                ORDER BY we.discovered_at DESC
                LIMIT 500
            """, (host_id,))
        else:
            cur.execute("""
                SELECT we.*, h.ip_address
                FROM web_enum we
                JOIN hosts h ON h.id = we.host_id
                WHERE h.engagement_id = ?
                ORDER BY we.discovered_at DESC
                LIMIT 500
            """, (engagement_id,))
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
    except Exception as e:
        st.error(f"Error al leer historial web: `{e}`")
        return

    if not rows:
        st.info("Sin hallazgos web previos para este engagement/host.", icon="🕸️")
        return

    st.caption(f"📚 **{len(rows)}** hallazgos históricos")
    _render_results_table(rows, key_prefix=f"hist_{host_id or engagement_id}")


# ─────────────────────────────────────────────────────────────────────────────
# Render principal
# ─────────────────────────────────────────────────────────────────────────────

def render():
    from modules.lang_utils import t

    # ── Header ────────────────────────────────────────────────────────────
    st.markdown(f"""
    <h1 style="font-family:'JetBrains Mono',monospace; color:#00ff00;
               font-size:1.8rem; margin-bottom:0.2rem;">
        {t("🕸️ Web Recon", "🕸️ Reconocimiento Web")}
    </h1>
    <p style="color:#8b949e; font-family:'Inter',sans-serif; margin-top:0;">
        {t("Directory, subdomain, and Virtual Host enumeration with ffuf and gobuster. All results persist in the database.", "Enumeración de directorios, subdominios y Virtual Hosts con ffuf y gobuster. Todos los resultados se persisten automáticamente en la base de datos.")}
    </p>
    <hr>
    """, unsafe_allow_html=True)

    # ── Verificar herramientas ─────────────────────────────────────────────
    ffuf_bin     = shutil.which("ffuf")
    gobuster_bin = shutil.which("gobuster")

    col_t1, col_t2, col_t3 = st.columns(3)
    with col_t1:
        if ffuf_bin:
            st.success(f"✅ ffuf: `{ffuf_bin}`")
        else:
            st.error(t("❌ ffuf not found", "❌ ffuf no encontrado"))
    with col_t2:
        if gobuster_bin:
            st.success(f"✅ gobuster: `{gobuster_bin}`")
        else:
            st.error(t("❌ gobuster not found", "❌ gobuster no encontrado"))
    with col_t3:
        sl_root = get_seclists_root()
        if sl_root:
            st.success(f"✅ SecLists: `{sl_root}`")
        else:
            st.warning(t("⚠️ SecLists not detected — using dirb fallback", "⚠️ SecLists no detectado — usando dirb fallback"))

    if not ffuf_bin and not gobuster_bin:
        st.error(
            t("❌ **No fuzzing tools available.**\n\n", "❌ **Ninguna herramienta de fuzzing disponible.**\n\n") +
            "```bash\nsudo apt-get install -y ffuf gobuster\n```"
        )
        return

    st.divider()

    # ── Selector de Engagement ─────────────────────────────────────────────
    st.markdown(t("### 📋 Engagement & Target", t("### 📋 Engagement & Target", "### 📋 Engagement & Objetivo")))
    engagements = list_engagements()
    if not engagements:
        st.info(
            t("ℹ️ No engagements. Create one in **📡 Infrastructure Scan**.", "ℹ️ No hay engagements. Crea uno en **📡 Escaneo de Infraestructura**."),
            icon="📋",
        )
        return

    col_eng, col_host = st.columns(2)

    with col_eng:
        eng_map = {f"{e['name']}  [{e['target']}]": e for e in engagements}
        sel_eng_key = st.selectbox("Engagement", list(eng_map.keys()), key="wrecon_eng")
        selected_eng = eng_map[sel_eng_key]
        engagement_id = selected_eng["id"]

    with col_host:
        hosts = get_hosts_for_engagement(engagement_id)
        if hosts:
            host_map = {
                f"{h['ip_address']}  ({h.get('hostname') or 'sin hostname'})": h
                for h in hosts
            }
            host_map[t("✏️ Manual Target (URL/domain)", "✏️ Objetivo manual (URL/dominio)")] = None
            sel_host_key = st.selectbox(t("Target Host", "Host objetivo"), list(host_map.keys()), key="wrecon_host")
            selected_host = host_map[sel_host_key]
        else:
            selected_host = None
            st.info("Sin hosts en la DB. Puedes usar objetivo manual.", icon="📡")

    # ── Modo de enumeración ────────────────────────────────────────────────
    st.divider()
    st.markdown("### 🎯 Modo de Enumeración")

    MODES = {
        "📁  Dir/Path Fuzzing    (ffuf)":      "dir",
        "📄  File Fuzzing        (ffuf)":      "file",
        "🌐  Subdomain Enum      (gobuster dns)":  "subdomain",
        "🏠  VHost Discovery     (gobuster vhost)": "vhost",
    }

    mode_label = st.radio(
        "Modo",
        options=list(MODES.keys()),
        horizontal=True,
        key="wrecon_mode",
        label_visibility="collapsed",
    )
    mode = MODES[mode_label]

    # Selección de herramienta disponible según modo
    if mode in ("dir", "file"):
        tool_name = "ffuf"
        tool_bin  = ffuf_bin
        if not tool_bin:
            st.error("❌ ffuf requerido para este modo. `sudo apt-get install ffuf`")
            return
    else:
        tool_name = "gobuster"
        tool_bin  = gobuster_bin
        if not tool_bin:
            st.error("❌ gobuster requerido para este modo. `sudo apt-get install gobuster`")
            return

    # ── Configuración del objetivo ─────────────────────────────────────────
    st.markdown("#### 🌐 Objetivo")
    col_url, col_port = st.columns([3, 1])

    with col_url:
        if mode in ("dir", "file"):
            if selected_host:
                # Detectar puertos web del host
                web_ports = []
                if selected_host:
                    ports_of_host = get_ports_for_host(selected_host["id"], only_open=True)
                    web_ports = [
                        p for p in ports_of_host
                        if p["port_number"] in {80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
                    ]

                if web_ports:
                    port_opts = {}
                    for p in web_ports:
                        scheme = "https" if p["port_number"] in {443, 8443} or p.get("tunnel") else "http"
                        url_suggest = f"{scheme}://{selected_host['ip_address']}:{p['port_number']}/FUZZ"
                        port_opts[f"{p['port_number']}/{p['protocol']} ({p.get('service_name','?')})  → {url_suggest}"] = url_suggest
                    port_opts["✏️ URL personalizada"] = ""
                    sel_port_opt = st.selectbox("Puerto web detectado", list(port_opts.keys()), key="wrecon_portopt")
                    prefilled = port_opts[sel_port_opt]
                else:
                    prefilled = f"http://{selected_host['ip_address']}/FUZZ" if selected_host else "http://TARGET/FUZZ"

                target_url = st.text_input(
                    "URL objetivo (usa FUZZ como marcador)",
                    value=prefilled,
                    placeholder="http://10.10.10.1/FUZZ",
                    key="wrecon_url",
                )
            else:
                target_url = st.text_input(
                    "URL objetivo (usa FUZZ como marcador)",
                    placeholder="http://TARGET/FUZZ",
                    key="wrecon_url_manual",
                )

        elif mode == "subdomain":
            if selected_host and selected_host.get("hostname"):
                default_domain = ".".join(selected_host["hostname"].split(".")[-2:])
            else:
                default_domain = ""
            target_url = st.text_input(
                "Dominio objetivo",
                value=default_domain,
                placeholder="target.htb",
                help="Sólo el dominio raíz, sin http://",
                key="wrecon_domain",
            )

        elif mode == "vhost":
            if selected_host:
                prefilled_vhost = f"http://{selected_host['ip_address']}"
            else:
                prefilled_vhost = "http://TARGET"
            vhost_ip_url = st.text_input(
                "URL base (IP del servidor)",
                value=prefilled_vhost,
                placeholder="http://10.10.10.1",
                key="wrecon_vhost_ip",
            )
            vhost_domain = st.text_input(
                "Dominio a fuzear (FUZZ.dominio.com)",
                placeholder="target.htb",
                key="wrecon_vhost_domain",
            )
            target_url = vhost_ip_url

    # ── Selector de Wordlist ───────────────────────────────────────────────
    st.markdown("#### 📚 Wordlist")
    wl_col1, wl_col2 = st.columns([3, 1])

    with wl_col1:
        available_wls = get_wordlists_for_type(mode)

        if not available_wls:
            st.error(
                f"❌ **No hay wordlists disponibles para el modo `{mode}`.**\n\n"
                f"Revisa que SecLists está en `~/seclists/` o que `/usr/share/dirb/wordlists/` existe."
            )
            return

        wl_options = {
            f"{w['label']}  [{w['line_count']:,} líneas · {w['size_kb']} KB]": w
            for w in available_wls
        }
        sel_wl_key = st.selectbox(
            "Wordlist",
            options=list(wl_options.keys()),
            key="wrecon_wordlist",
        )
        selected_wl = wl_options[sel_wl_key]
        wordlist_path = selected_wl["path"]

    with wl_col2:
        st.markdown("<br>", unsafe_allow_html=True)
        custom_wl = st.text_input(
            "O ruta personalizada",
            placeholder="/ruta/a/mi/lista.txt",
            key="wrecon_custom_wl",
        )
        if custom_wl.strip():
            wordlist_path = custom_wl.strip()

    # Info de la wordlist seleccionada
    if wordlist_path:
        wl_path_obj = Path(wordlist_path)
        if wl_path_obj.exists():
            wl_size_kb = round(wl_path_obj.stat().st_size / 1024, 1)
            preview_lines = []
            with open(wordlist_path, "r", errors="ignore") as f:
                for i, line in enumerate(f):
                    if i >= 8:
                        break
                    if line.strip():
                        preview_lines.append(line.rstrip())
            with st.expander(f"👁️ Preview: `{wl_path_obj.name}`  ({wl_size_kb} KB)", expanded=False):
                st.code("\n".join(preview_lines) + "\n...", language="text")
                st.caption(f"Ruta completa: `{wordlist_path}`")
        else:
            st.warning(
                f"⚠️ **Wordlist no encontrada:** `{wordlist_path}`\n\n"
                "Verifica la ruta o selecciona otra del catálogo."
            )
            wordlist_path = None

    # ── Opciones avanzadas ─────────────────────────────────────────────────
    with st.expander("⚙️ Opciones Avanzadas", expanded=False):
        adv1, adv2, adv3 = st.columns(3)

        with adv1:
            threads     = st.number_input("Threads", min_value=1, max_value=200, value=40, key="wrecon_threads")
            timeout_req = st.number_input("Timeout request (s)", min_value=1, max_value=60, value=10, key="wrecon_timeout")
            scan_timeout= st.number_input("Timeout total (s)", min_value=30, max_value=3600, value=300, step=30, key="wrecon_scan_timeout")

        with adv2:
            if mode in ("dir", "file"):
                match_codes  = st.text_input("Match codes (ffuf -mc)", value="200-299,301,302,307,401,403", key="wrecon_mc")
                filter_size  = st.text_input("Filter size (ffuf -fs)", value="", placeholder="0,1234", key="wrecon_fs")
                follow_redir = st.checkbox("Seguir redirecciones (-r)", value=False, key="wrecon_redir")
                rate_limit   = st.number_input("Rate limit (req/s, 0=sin límite)", min_value=0, max_value=5000, value=0, key="wrecon_rate")
            elif mode == "file":
                extensions = st.text_input("Extensiones", value=".php,.html,.js,.txt,.bak", key="wrecon_ext")
            elif mode == "subdomain":
                dns_resolver = st.text_input("Resolver DNS personalizado", placeholder="8.8.8.8", key="wrecon_resolver")
            elif mode == "vhost":
                vhost_filter_codes = st.text_input("Excluir códigos VHost", placeholder="404,400", key="wrecon_vhost_fc")
                no_tls = st.checkbox("Skip TLS validation (-k)", value=True, key="wrecon_notls")

        with adv3:
            if mode in ("dir", "file"):
                extra_headers = st.text_area(
                    "Headers adicionales",
                    placeholder="Authorization: Bearer TOKEN\nCookie: session=abc123",
                    height=100,
                    key="wrecon_headers",
                )
            st.markdown("**Auto-calibración:**")
            if mode in ("dir", "file"):
                auto_calibrate = st.checkbox("ffuf -ac (auto-calibrar filtros)", value=False, key="wrecon_ac")

    st.divider()

    # ── Botón de ejecución ─────────────────────────────────────────────────
    col_run, col_info = st.columns([1, 3])
    with col_run:
        run_btn = st.button(
            "⚡ INICIAR ENUMERACIÓN",
            use_container_width=True,
            type="primary",
            key="wrecon_run",
        )

    # ── Historial previo ───────────────────────────────────────────────────
    st.markdown("### 📚 Hallazgos Previos")
    host_id_for_hist = selected_host["id"] if selected_host else None
    _render_web_history(engagement_id, host_id_for_hist)

    # ── Lógica de ejecución ────────────────────────────────────────────────
    if not run_btn:
        return

    # ── Validaciones pre-ejecución ─────────────────────────────────────────
    errors = []

    if not wordlist_path:
        errors.append("Wordlist no seleccionada o no existe en el sistema.")
    elif not Path(wordlist_path).exists():
        errors.append(f"Wordlist no encontrada: `{wordlist_path}`")

    raw_target = ""
    if mode in ("dir", "file"):
        raw_target = target_url.strip() if "target_url" in dir() else st.session_state.get("wrecon_url","").strip()
        if not raw_target:
            errors.append("URL objetivo vacía.")
        elif "FUZZ" not in raw_target:
            errors.append("La URL debe contener la palabra clave **FUZZ** (ej: `http://target/FUZZ`).")
        elif not URL_RE.match(raw_target.replace("FUZZ", "x")):
            errors.append(f"URL inválida: `{raw_target}`. Formato: `http://HOST/FUZZ`")

    elif mode == "subdomain":
        raw_target = target_url.strip() if "target_url" in dir() else ""
        if not raw_target:
            errors.append("Dominio objetivo vacío.")
        elif not DOMAIN_RE.match(raw_target):
            errors.append(f"Dominio inválido: `{raw_target}`. Formato: `target.htb`")

    elif mode == "vhost":
        raw_target = vhost_ip_url.strip()
        vhost_dom  = vhost_domain.strip()
        if not raw_target:
            errors.append("URL base vacía.")
        if not vhost_dom:
            errors.append("Dominio VHost vacío.")
        elif not DOMAIN_RE.match(vhost_dom):
            errors.append(f"Dominio VHost inválido: `{vhost_dom}`")

    if errors:
        for err in errors:
            st.error(f"❌ {err}")
        return

    # ── Construir comando ──────────────────────────────────────────────────
    scan_uuid  = str(uuid.uuid4())
    output_file = str(SCANS_DIR / f"web_{scan_uuid[:8]}.json")

    if mode in ("dir", "file"):
        ext_val = st.session_state.get("wrecon_ext", "")
        cmd = _build_ffuf_cmd(
            tool_bin=ffuf_bin,
            url=raw_target,
            wordlist_path=wordlist_path,
            mode=mode,
            threads=threads,
            timeout=timeout_req,
            extra_headers=st.session_state.get("wrecon_headers",""),
            follow_redirect=st.session_state.get("wrecon_redir", False),
            match_codes=st.session_state.get("wrecon_mc","200-299,301,302,307,401,403"),
            filter_size=st.session_state.get("wrecon_fs",""),
            rate_limit=st.session_state.get("wrecon_rate", 0),
            output_file=output_file,
            extensions=ext_val if mode == "file" else "",
        )
        if st.session_state.get("wrecon_ac", False):
            cmd += ["-ac"]

    elif mode == "subdomain":
        output_file = str(SCANS_DIR / f"dns_{scan_uuid[:8]}.txt")
        cmd = _build_gobuster_dns_cmd(
            tool_bin=gobuster_bin,
            domain=raw_target,
            wordlist_path=wordlist_path,
            threads=threads,
            resolver=st.session_state.get("wrecon_resolver",""),
            output_file=output_file,
        )

    elif mode == "vhost":
        output_file = str(SCANS_DIR / f"vhost_{scan_uuid[:8]}.txt")
        cmd = _build_gobuster_vhost_cmd(
            tool_bin=gobuster_bin,
            url=raw_target,
            domain=vhost_dom,
            wordlist_path=wordlist_path,
            threads=threads,
            filter_codes=st.session_state.get("wrecon_vhost_fc",""),
            output_file=output_file,
            no_tls=st.session_state.get("wrecon_notls", True),
        )

    # ── Ejecutar ───────────────────────────────────────────────────────────
    st.markdown("### ⚡ Ejecutando Enumeración")
    st.code(" ".join(cmd), language="bash")

    progress_bar  = st.progress(0, text="Iniciando...")
    log_container = st.empty()

    try:
        returncode, stdout, stderr = _run_tool_realtime(
            cmd=cmd,
            timeout_secs=st.session_state.get("wrecon_scan_timeout", 300),
            progress_bar=progress_bar,
            log_container=log_container,
        )
    except TimeoutError as e:
        st.error(f"⏱️ **Timeout:** {e}")
        return
    except FileNotFoundError:
        st.error(f"❌ Binario `{tool_bin}` no encontrado durante ejecución.")
        return
    except Exception as e:
        st.error(f"❌ Error inesperado: `{type(e).__name__}: {e}`")
        return

    # ── Detectar errores de conectividad ───────────────────────────────────
    connectivity_signals = [
        "connection refused", "no route to host", "connection timed out",
        "could not connect", "dial tcp", "no such host",
        "i/o timeout", "EOF", "network unreachable",
    ]
    stderr_lower = stderr.lower()
    rate_limit_signals = ["too many requests", "429", "rate limit", "blocked"]

    if any(sig in stderr_lower for sig in connectivity_signals):
        st.error(
            "❌ **El objetivo es inalcanzable o bloqueó la conexión.**\n\n"
            "Causas posibles:\n"
            "- El servidor no está activo o el puerto está cerrado\n"
            "- Firewall bloqueando las peticiones\n"
            "- IP o URL incorrecta\n\n"
            f"**Stderr:**\n```\n{stderr[-400:]}\n```"
        )
        return

    if any(sig in stderr_lower for sig in rate_limit_signals):
        st.error(
            "❌ **Rate Limiting detectado.** El servidor bloqueó la conexión por exceso de peticiones.\n\n"
            "Recomendaciones:\n"
            "- Reduce los threads (actual: {threads})\n"
            "- Activa el rate limit (`req/s`)\n"
            "- Añade delay entre peticiones (`-p 0.1`)"
        )
        return

    if returncode not in (0, 1):  # gobuster retorna 1 en algunos casos normales
        st.error(
            f"❌ **La herramienta terminó con error (código {returncode}).**\n\n"
            f"```\n{stderr[-500:]}\n```"
        )
        return

    progress_bar.progress(95, text="Parseando resultados...")

    # ── Parsear resultados ─────────────────────────────────────────────────
    findings = []
    try:
        if mode in ("dir", "file"):
            if Path(output_file).exists() and Path(output_file).stat().st_size > 0:
                findings = _parse_ffuf_json(output_file)
            else:
                findings = []
        elif mode == "subdomain":
            out_path = Path(output_file)
            if out_path.exists():
                findings = _parse_gobuster_dns(out_path.read_text(errors="ignore"), raw_target)
            else:
                findings = _parse_gobuster_dns(stdout, raw_target)
        elif mode == "vhost":
            out_path = Path(output_file)
            if out_path.exists():
                content = out_path.read_text(errors="ignore")
            else:
                content = stdout
            findings = _parse_gobuster_vhost(content, raw_target)

    except json.JSONDecodeError as e:
        st.warning(
            f"⚠️ **JSON de salida malformado.** No se pudieron parsear todos los resultados.\n\n"
            f"Error: `{e}`"
        )
        # Intentar mostrar raw
        with st.expander("Raw output", expanded=True):
            st.code(stdout[:2000] or stderr[:2000], language="text")
        return
    except Exception as e:
        st.warning(f"⚠️ Error al parsear resultados: `{type(e).__name__}: {e}`")
        return

    progress_bar.progress(98, text="Guardando en base de datos...")

    if not findings:
        progress_bar.progress(100, text="Completado.")
        st.info(
            f"ℹ️ **Sin hallazgos** para este objetivo con la wordlist seleccionada.\n\n"
            "Prueba con:\n"
            "- Una wordlist más grande (ej: `raft-large-directories.txt`)\n"
            "- Cambiar los códigos de match (`-mc`)\n"
            "- Verificar que el target responde correctamente",
            icon="🔍",
        )
        return

    # ── Persistir en DB ────────────────────────────────────────────────────
    host_id_db  = selected_host["id"] if selected_host else None
    port_id_db  = None

    # Buscar port_id del puerto web si aplica
    if host_id_db and mode in ("dir", "file"):
        try:
            from urllib.parse import urlparse
            parsed_url = urlparse(raw_target)
            port_num = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
            ports_of_host = get_ports_for_host(host_id_db, only_open=True)
            port_match = next(
                (p for p in ports_of_host if p["port_number"] == port_num), None
            )
            if port_match:
                port_id_db = port_match["id"]
        except Exception:
            pass

    if host_id_db:
        saved = _persist_web_findings(
            host_id=host_id_db,
            port_id=port_id_db,
            findings=findings,
            tool_used=tool_name,
            wordlist_path=wordlist_path,
            scan_uuid=scan_uuid,
            enum_type=mode,
        )
    else:
        saved = 0
        st.warning(
            "⚠️ Sin host de DB seleccionado — resultados **no persistidos**. "
            "Selecciona un host de la DB para guardar automáticamente.",
            icon="💾",
        )

    progress_bar.progress(100, text="✅ Completado.")

    # ── Resumen de resultados ──────────────────────────────────────────────
    st.markdown("### 📊 Resultados")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("🔍 Hallazgos totales", len(findings))
    m2.metric("💾 Guardados en DB", saved)

    status_counts = {}
    for f in findings:
        code = f.get("http_status", 0)
        status_counts[code] = status_counts.get(code, 0) + 1
    top_codes = sorted(status_counts.items(), key=lambda x: -x[1])[:3]
    m3.metric("📈 Código más común", top_codes[0][0] if top_codes else "—")
    m4.metric("📁 Output guardado", f"scans/json/{Path(output_file).name}")

    # Distribución de códigos HTTP
    if status_counts and mode in ("dir", "file"):
        st.markdown("**Distribución de códigos HTTP:**")
        dist_cols = st.columns(min(len(status_counts), 6))
        for i, (code, count) in enumerate(sorted(status_counts.items())):
            if i < 6:
                dist_cols[i].metric(_status_badge_html(code), count)

    # Tabla interactiva
    st.markdown("**Tabla de hallazgos:**")
    _render_results_table(findings, key_prefix=f"scan_{scan_uuid[:6]}")

    st.rerun()
