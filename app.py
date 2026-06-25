"""
app.py — Siege Mapper
=====================
Entry point principal de Streamlit.

Responsabilidades:
  - Configurar la página (wide layout, dark mode vía config.toml)
  - Validar privilegios root (os.geteuid) y mostrar warning prominente
  - Inicializar la DB en el primer arranque (init_db)
  - Renderizar el sidebar de navegación con 4 módulos
  - Inyectar CSS global para reforzar el dark theme y tipografía
  - Enrutar al módulo seleccionado
"""

import os
import sys
import streamlit as st

# ── Page config DEBE ir antes de cualquier otra llamada st.* ─────────────────
st.set_page_config(
    page_title="Siege Mapper",
    page_icon="⚔️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        "Get Help": None,
        "Report a bug": None,
        "About": "**Siege Mapper** · Tactical Recon & Enumeration Platform\nv0.1.0 · Ethical Hacking Only",
    },
)

# ── CSS Global ────────────────────────────────────────────────────────────────
GLOBAL_CSS = """
<style>
/* ── Importar fuente ── */
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@300;400;500;600;700&display=swap');

/* ── Variables ── */
:root {
    --bg-primary:     #0e1117;
    --bg-secondary:   #161b22;
    --bg-tertiary:    #1c2128;
    --bg-card:        #21262d;
    --accent-green:   #00ff00;
    --accent-green-d: #00cc00;
    --accent-red:     #ff4444;
    --accent-orange:  #ff8800;
    --accent-blue:    #58a6ff;
    --accent-purple:  #bc8cff;
    --text-primary:   #fafafa;
    --text-secondary: #8b949e;
    --text-muted:     #484f58;
    --border-color:   #30363d;
    --border-accent:  #00ff0044;
}

/* ── Reset base ── */
html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
    background-color: var(--bg-primary) !important;
    color: var(--text-primary) !important;
}

/* ── Sidebar ── */
[data-testid="stSidebar"] {
    background: var(--bg-secondary) !important;
    border-right: 1px solid var(--border-color);
}
/* Aplicar tipografía a todo por defecto */
[data-testid="stSidebar"] * {
    font-family: 'JetBrains Mono', monospace !important;
}

/* Forzar la fuente Material para el botón de colapsar y que no muestre texto crudo */
[data-testid="collapsedControl"] *,
[data-testid="stSidebarCollapseButton"] *,
.stIcon, 
[class*="material-"] {
    font-family: "Material Symbols Rounded", "Material Icons", "Material Icons Outlined", sans-serif !important;
}

/* ── Deshabilitar redimensionado del Sidebar ── */
[data-testid="stSidebarResizer"] {
    display: none !important;
}

/* ── Sidebar radio (navegación) ── */
[data-testid="stSidebar"] [data-testid="stRadio"] > div {
    gap: 4px;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label {
    background: var(--bg-tertiary);
    border: 1px solid var(--border-color);
    border-radius: 6px;
    padding: 12px 14px !important;
    cursor: pointer;
    transition: all 0.2s ease;
    font-size: 0.85rem !important;
    color: var(--text-secondary) !important;
    
    /* Centrado uniforme */
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    width: 100% !important;
    box-sizing: border-box !important;
    text-align: center !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:hover {
    border-color: var(--accent-green);
    color: var(--accent-green) !important;
    background: var(--bg-card);
    box-shadow: 0 0 8px var(--border-accent);
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label[data-testid*="checked"],
[data-testid="stSidebar"] [data-testid="stRadio"] [aria-checked="true"] + label,
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) {
    border-color: var(--accent-green) !important;
    color: var(--accent-green) !important;
    background: #00ff0011 !important;
}

/* ── Métricas / KPI cards ── */
[data-testid="stMetric"] {
    background: var(--bg-card);
    border: 1px solid var(--border-color);
    border-radius: 8px;
    padding: 16px !important;
    transition: border-color 0.2s ease;
}
[data-testid="stMetric"]:hover {
    border-color: var(--accent-green);
    box-shadow: 0 0 12px var(--border-accent);
}
[data-testid="stMetricLabel"] {
    color: var(--text-secondary) !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.7rem !important;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}
[data-testid="stMetricValue"] {
    color: var(--accent-green) !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 1.8rem !important;
    font-weight: 700 !important;
}

/* ── Botones principales ── */
[data-testid="stButton"] > button {
    background: transparent !important;
    border: 1px solid var(--accent-green) !important;
    color: var(--accent-green) !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-weight: 600 !important;
    border-radius: 6px !important;
    transition: all 0.2s ease !important;
    letter-spacing: 0.03em;
}
[data-testid="stButton"] > button:hover {
    background: var(--accent-green) !important;
    color: var(--bg-primary) !important;
    box-shadow: 0 0 16px var(--border-accent) !important;
}

/* ── Inputs de texto ── */
[data-testid="stTextInput"] input,
[data-testid="stTextArea"] textarea,
[data-testid="stSelectbox"] > div > div {
    background: var(--bg-tertiary) !important;
    border: 1px solid var(--border-color) !important;
    color: var(--text-primary) !important;
    font-family: 'JetBrains Mono', monospace !important;
    border-radius: 6px !important;
}
[data-testid="stTextInput"] input:focus,
[data-testid="stTextArea"] textarea:focus {
    border-color: var(--accent-green) !important;
    box-shadow: 0 0 8px var(--border-accent) !important;
}

/* ── Dataframes ── */
[data-testid="stDataFrame"] {
    border: 1px solid var(--border-color) !important;
    border-radius: 8px !important;
    overflow: hidden;
}

/* ── Tabs ── */
[data-testid="stTabs"] [data-baseweb="tab-list"] {
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border-color);
    gap: 0;
}
[data-testid="stTabs"] [data-baseweb="tab"] {
    background: transparent !important;
    color: var(--text-secondary) !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.8rem !important;
    border-bottom: 2px solid transparent !important;
    padding: 10px 20px !important;
    transition: all 0.2s ease;
}
[data-testid="stTabs"] [data-baseweb="tab"]:hover {
    color: var(--accent-green) !important;
}
[data-testid="stTabs"] [aria-selected="true"] {
    color: var(--accent-green) !important;
    border-bottom-color: var(--accent-green) !important;
    background: #00ff0008 !important;
}

/* ── Alertas ── */
[data-testid="stAlert"] {
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.82rem !important;
    border-left-width: 4px !important;
}

/* ── Code blocks ── */
[data-testid="stCode"] {
    background: var(--bg-tertiary) !important;
    border: 1px solid var(--border-color) !important;
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* ── Scrollbar personalizado ── */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: var(--bg-secondary); }
::-webkit-scrollbar-thumb { background: var(--border-color); border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: var(--accent-green); }

/* ── Spinner / progress ── */
[data-testid="stSpinner"] {
    color: var(--accent-green) !important;
}

/* ── Quitar padding excesivo del main ── */
.block-container {
    padding-top: 1.5rem !important;
    padding-bottom: 2rem !important;
    max-width: 100% !important;
}

/* ── Separador personalizado ── */
hr {
    border-color: var(--border-color) !important;
    margin: 1rem 0 !important;
}
</style>
"""

st.markdown(GLOBAL_CSS, unsafe_allow_html=True)

# ── Imports internos (después de set_page_config) ─────────────────────────────
from database import init_db
from modules.wordlists import sync_seclists_to_db, is_seclists_available, get_seclists_root

# ─── Inicializar DB (sólo una vez por sesión) ─────────────────────────────────
if "db_initialized" not in st.session_state:
    ok = init_db()
    st.session_state["db_initialized"] = ok
    if not ok:
        st.error(
            "❌ **Error crítico:** No se pudo inicializar la base de datos. "
            "Revisa los permisos de escritura en `data/` y el archivo `data/siege_mapper.log`."
        )
        st.stop()
    # Registrar SecLists en DB si está disponible (silencioso, no bloquea)
    if is_seclists_available():
        sync_seclists_to_db()
        st.session_state["seclists_root"] = str(get_seclists_root())
    else:
        st.session_state["seclists_root"] = None

# ─── Estado de Idioma ─────────────────────────────────────────────────────────
if "lang" not in st.session_state:
    st.session_state["lang"] = "EN"

lang = st.session_state["lang"]

# ─── Banner de advertencia: privilegios root ───────────────────────────────────
IS_ROOT = (os.geteuid() == 0)

if not IS_ROOT:
    if lang == "EN":
        st.warning(
            "⚠️ **No root privileges.** "
            "SYN scans (`-sS`), OS detection (`-O`) and advanced Nmap NSE scripts "
            "**require** running the app as root.\n\n"
            "Relaunch with:  `sudo streamlit run app.py`\n\n"
            "_Arsenal and basic Web Recon modules will work without root._",
            icon="🔒",
        )
    else:
        st.warning(
            "⚠️ **Sin privilegios root.** "
            "Los escaneos SYN (`-sS`), detección de OS (`-O`) y scripts NSE avanzados de Nmap "
            "**requieren** ejecutar la app como root.\n\n"
            "Relanza con:  `sudo streamlit run app.py`\n\n"
            "_Los módulos de Arsenal y Web Recon básico funcionarán sin root._",
            icon="🔒",
        )

# ─── Sidebar ──────────────────────────────────────────────────────────────────
with st.sidebar:
    # Logo / Header
    st.markdown("""
    <div style="text-align:center; padding: 1rem 0 0.5rem 0;">
        <div style="font-family:'JetBrains Mono',monospace; font-size:1.8rem;
                    font-weight:700; color:#00ff00; letter-spacing:0.05em;
                    text-shadow: 0 0 20px #00ff0066;">
            ⚔️ SIEGE
        </div>
        <div style="font-family:'JetBrains Mono',monospace; font-size:0.75rem;
                    color:#8b949e; letter-spacing:0.3em; text-transform:uppercase;
                    margin-top:-4px;">
            M A P P E R
        </div>
        <div style="height:1px; background:linear-gradient(90deg,transparent,#00ff00,transparent);
                    margin: 0.75rem 0;"></div>
    </div>
    """, unsafe_allow_html=True)

    # Indicador de privilegios en sidebar
    if IS_ROOT:
        st.markdown(
            '<div style="text-align:center; font-family:\'JetBrains Mono\',monospace; '
            'font-size:0.7rem; color:#00ff00; margin-bottom:0.5rem;">'
            '🟢 ROOT · FULL POWER</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div style="text-align:center; font-family:\'JetBrains Mono\',monospace; '
            'font-size:0.7rem; color:#ff8800; margin-bottom:0.5rem;">'
            '🟡 LIMITED · NO ROOT</div>',
            unsafe_allow_html=True,
        )

    # Selector de Idioma
    col_en, col_es = st.columns(2)
    with col_en:
        if st.button("🇬🇧 EN", type="primary" if lang=="EN" else "secondary", use_container_width=True):
            st.session_state["lang"] = "EN"
            st.rerun()
    with col_es:
        if st.button("🇪🇸 ES", type="primary" if lang=="ES" else "secondary", use_container_width=True):
            st.session_state["lang"] = "ES"
            st.rerun()

    st.markdown("**`NAVIGATION`**")

    # Navegación principal
    if lang == "EN":
        PAGES = {
            "🗺️  Engagement Map":             "dashboard",
            "📡  Infrastructure Scan":        "scanner",
            "🕸️  Web Recon":                  "web_recon",
            "🗡️  Arsenal":                    "arsenal",
            "📄  Timeline & Reports":         "report",
        }
    else:
        PAGES = {
            "🗺️  Mapa de Engagement":          "dashboard",
            "📡  Escaneo de Infraestructura":  "scanner",
            "🕸️  Web Recon":                  "web_recon",
            "🗡️  Arsenal":                    "arsenal",
            "📄  Timeline & Reportes":         "report",
        }

    selected_label = st.radio(
        label=" ",
        options=list(PAGES.keys()),
        label_visibility="collapsed",
        key="nav_selection",
    )
    active_page = PAGES[selected_label]

    # SecLists status badge
    sl_root = st.session_state.get("seclists_root")
    if sl_root:
        st.markdown(
            '<div style="font-family:\'JetBrains Mono\',monospace; font-size:0.65rem; '
            'color:#00ff00; text-align:center; margin-bottom:0.4rem;">'
            '📦 SecLists ✓</div>'
            f'<div style="font-family:\'JetBrains Mono\',monospace; font-size:0.6rem; '
            f'color:#484f58; text-align:center; word-break:break-all;">{sl_root}</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div style="font-family:\'JetBrains Mono\',monospace; font-size:0.65rem; '
            'color:#ff8800; text-align:center; margin-bottom:0.4rem;">'
            '📦 SecLists ✗  no detectado</div>',
            unsafe_allow_html=True,
        )

    # Footer del sidebar
    st.markdown("---")
    st.markdown(
        '<div style="font-family:\'JetBrains Mono\',monospace; font-size:0.65rem; '
        'color:#484f58; text-align:center; line-height:1.6;">'
        'Siege Mapper v0.1.0<br>'
        'For Authorized Use Only<br>'
        '⚖️ Ethical Hacking Only'
        '</div>',
        unsafe_allow_html=True,
    )

# ─── Enrutamiento de módulos ──────────────────────────────────────────────────
try:
    if active_page == "dashboard":
        from modules.dashboard import render
        render()

    elif active_page == "scanner":
        from modules.scanner import render
        render()

    elif active_page == "web_recon":
        from modules.web_recon import render
        render()

    elif active_page == "arsenal":
        from modules.arsenal import render
        render()

    elif active_page == "report":
        from modules.report import render
        render()

except ImportError as e:
    st.info(
        f"🔧 **Módulo en construcción:** `{active_page}`\n\n"
        f"Este módulo aún no ha sido implementado. "
        f"Error de importación: `{e}`"
    )
except Exception as e:
    st.error(
        f"❌ **Error inesperado al cargar el módulo `{active_page}`:**\n\n"
        f"`{type(e).__name__}: {e}`\n\n"
        "Revisa `data/siege_mapper.log` para más detalles."
    )
