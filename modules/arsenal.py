"""
modules/arsenal.py
==================
Módulo 4: 🗡️ Arsenal — Cheat Sheets, Payloads & Wordlists

Estructura:
  - Barra de Omni-Search superior (filtra TODO en tiempo real)
  - Tab 1 [Local]  : Cheat sheets .md/.txt de arsenal/local/
  - Tab 2 [Global] : Browser de SecLists + gestión de repos git
  - Tab 3 [Repos]  : Clonar/actualizar repositorios externos

Caminos No Felices cubiertos:
  - arsenal/local/ no existe → os.makedirs silencioso
  - Carpeta local vacía → st.info con instrucciones
  - git clone falla → st.error "Falla de red: No se pudo sincronizar"
  - Wordlist no legible → st.warning
  - SecLists ausente → fallback a dirb + instrucciones de instalación
"""

import os
import re
import hashlib
import shutil
import subprocess
from pathlib import Path

import streamlit as st
import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from database import get_connection
from modules.wordlists import (
    get_seclists_root,
    is_seclists_available,
    get_all_available_wordlists,
    DIRB_ROOT,
)

# ── Rutas ────────────────────────────────────────────────────────────────────
BASE_DIR      = Path(__file__).parent.parent
LOCAL_DIR     = BASE_DIR / "arsenal" / "local"
GLOBAL_DIR    = BASE_DIR / "arsenal" / "global"

# Garantizar que existen
LOCAL_DIR.mkdir(parents=True, exist_ok=True)
GLOBAL_DIR.mkdir(parents=True, exist_ok=True)

# Repos predefinidos conocidos
KNOWN_REPOS = [
    {
        "name":        "SecLists",
        "url":         "https://github.com/danielmiessler/SecLists",
        "description": "The Premier Security Testing Resource — wordlists para todos los ataques",
        "local_path":  str(GLOBAL_DIR / "SecLists"),
    },
    {
        "name":        "PayloadsAllTheThings",
        "url":         "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "description": "Lista de payloads y bypass para pentesting y CTF",
        "local_path":  str(GLOBAL_DIR / "PayloadsAllTheThings"),
    },
    {
        "name":        "HackTricks",
        "url":         "https://github.com/carlospolop/hacktricks",
        "description": "Libro wiki de técnicas de hacking y pentesting",
        "local_path":  str(GLOBAL_DIR / "HackTricks"),
    },
    {
        "name":        "dirsearch-wordlists",
        "url":         "https://github.com/maurosoria/dirsearch",
        "description": "Wordlists y herramienta dirsearch",
        "local_path":  str(GLOBAL_DIR / "dirsearch"),
    },
]

# Tags → íconos para cheat sheets
TAG_ICONS = {
    "xss":             "🔥",
    "sqli":            "💉",
    "lfi":             "📂",
    "rfi":             "📂",
    "ssti":            "🧪",
    "cmdi":            "💥",
    "rce":             "💥",
    "privesc":         "⬆️",
    "linux":           "🐧",
    "windows":         "🪟",
    "reverse-shell":   "🐚",
    "shell":           "🐚",
    "web":             "🌐",
    "injection":       "💉",
    "database":        "🗄️",
    "post-exploitation":"🎯",
    "default":         "📄",
}


# ─────────────────────────────────────────────────────────────────────────────
# Helpers de parseo de archivos locales
# ─────────────────────────────────────────────────────────────────────────────

def _parse_frontmatter(content: str) -> tuple[dict, str]:
    """
    Extrae metadatos del YAML-like frontmatter de un .md.
    Formato esperado en líneas de comentario:
      # Título
      **Tags:** tag1, tag2, tag3
    Retorna (meta_dict, body_content)
    """
    meta = {"title": "", "tags": []}
    lines = content.splitlines()

    # Título: primera línea con # al inicio
    for line in lines[:5]:
        if line.strip().startswith("# "):
            meta["title"] = line.strip().lstrip("# ").strip()
            break

    # Tags: línea con **Tags:**
    for line in lines:
        if line.strip().lower().startswith("**tags:**"):
            tags_raw = line.split(":", 1)[1].strip() if ":" in line else ""
            # Limpiar posibles ** residuales del markdown bold
            tags_raw = tags_raw.replace("**", "").strip()
            meta["tags"] = [t.strip() for t in tags_raw.split(",") if t.strip()]
            break

    return meta, content


def _get_icon_for_tags(tags: list[str]) -> str:
    for tag in tags:
        if tag.lower() in TAG_ICONS:
            return TAG_ICONS[tag.lower()]
    return TAG_ICONS["default"]


def _load_local_files() -> list[dict]:
    """
    Lee todos los .md y .txt de arsenal/local/.
    Retorna lista de dicts con: filename, title, tags, icon, content, path, ext
    """
    files = []
    if not LOCAL_DIR.exists():
        return files

    for f in sorted(LOCAL_DIR.iterdir()):
        if f.suffix.lower() not in (".md", ".txt"):
            continue
        try:
            content = f.read_text(encoding="utf-8", errors="replace")
            meta, body = _parse_frontmatter(content)
            title = meta["title"] or f.stem.replace("_", " ").title()
            tags  = meta["tags"]
            files.append({
                "filename": f.name,
                "title":    title,
                "tags":     tags,
                "icon":     _get_icon_for_tags(tags),
                "content":  body,
                "path":     str(f),
                "ext":      f.suffix.lower(),
            })
        except Exception:
            continue
    return files


def _extract_code_blocks(content: str) -> list[str]:
    """Extrae todos los bloques de código ``` del markdown."""
    pattern = re.compile(r"```(?:\w+)?\n(.*?)```", re.DOTALL)
    return [m.group(1).strip() for m in pattern.finditer(content)]


# ─────────────────────────────────────────────────────────────────────────────
# Tab 1 — Arsenal Local
# ─────────────────────────────────────────────────────────────────────────────

def _render_local_tab(search_query: str):
    """Renderiza el tab de cheat sheets locales."""

    col_actions = st.columns([3, 1])
    with col_actions[1]:
        if st.button("📂 Abrir carpeta local", use_container_width=True, key="open_local_dir"):
            st.code(str(LOCAL_DIR), language="bash")
            st.caption("Añade archivos .md o .txt aquí para que aparezcan automáticamente.")

    files = _load_local_files()

    if not files:
        st.info(
            f"📂 **La carpeta `arsenal/local/` está vacía.**\n\n"
            "Añade archivos `.md` o `.txt` en:\n"
            f"`{LOCAL_DIR}`\n\n"
            "Formato recomendado:\n"
            "```markdown\n# Título del Cheat Sheet\n**Tags:** xss, web, injection\n---\n## Sección\n```payload```\n```",
            icon="📋",
        )
        return

    # Filtrar por búsqueda
    if search_query:
        q = search_query.lower()
        files = [
            f for f in files
            if q in f["title"].lower()
            or q in f["content"].lower()
            or any(q in t.lower() for t in f["tags"])
        ]

    if not files:
        st.warning(f"🔍 Sin resultados para: **`{search_query}`**")
        return

    # Filtro por tags disponibles
    all_tags = sorted({t for f in files for t in f["tags"]})
    if all_tags:
        sel_tags = st.multiselect(
            "Filtrar por tag",
            options=all_tags,
            default=[],
            key="local_tag_filter",
        )
        if sel_tags:
            files = [f for f in files if any(t in sel_tags for t in f["tags"])]

    st.caption(f"📚 **{len(files)}** cheat sheet(s) disponibles")

    # ── Renderizar cada archivo ────────────────────────────────────────────
    for file_data in files:
        icon    = file_data["icon"]
        title   = file_data["title"]
        tags    = file_data["tags"]
        content = file_data["content"]
        fpath   = file_data["path"]

        tag_badges = "  ".join([
            f"`{t}`" for t in tags
        ]) if tags else ""

        with st.expander(
            f"{icon}  **{title}**   {tag_badges}",
            expanded=(len(files) == 1),
        ):
            # Barra de acciones del cheat sheet
            act1, act2, act3 = st.columns([2, 2, 2])
            with act1:
                st.caption(f"📁 `{file_data['filename']}`")
            with act2:
                st.download_button(
                    "⬇️ Descargar",
                    data=content,
                    file_name=file_data["filename"],
                    mime="text/markdown" if file_data["ext"] == ".md" else "text/plain",
                    key=f"dl_{file_data['filename']}",
                    use_container_width=True,
                )
            with act3:
                # Mostrar ruta absoluta para copiar
                if st.button("📋 Copiar ruta", key=f"path_{file_data['filename']}", use_container_width=True):
                    st.code(fpath, language="bash")

            st.divider()

            # Renderizar contenido
            if file_data["ext"] == ".md":
                st.markdown(content, unsafe_allow_html=False)
            else:
                st.text(content)

            # Bloques de código con botón de copia
            code_blocks = _extract_code_blocks(content)
            if code_blocks:
                st.divider()
                st.markdown(f"**💊 {len(code_blocks)} bloque(s) de payload — copia directa:**")
                for i, block in enumerate(code_blocks):
                    col_code, col_copy = st.columns([5, 1])
                    with col_code:
                        st.code(block[:800], language="bash")
                    with col_copy:
                        st.download_button(
                            "📋",
                            data=block,
                            file_name=f"payload_{i+1}.txt",
                            mime="text/plain",
                            key=f"copy_{file_data['filename']}_{i}",
                            help="Descargar este payload",
                        )


# ─────────────────────────────────────────────────────────────────────────────
# Tab 2 — Browser Global (SecLists)
# ─────────────────────────────────────────────────────────────────────────────

def _render_global_tab(search_query: str):
    """Browser de SecLists y wordlists globales."""

    # ── Estado de SecLists ─────────────────────────────────────────────────
    sl_root = get_seclists_root()

    if sl_root:
        st.success(
            f"✅ **SecLists detectado:** `{sl_root}`",
            icon="📦",
        )
    else:
        st.warning(
            "⚠️ **SecLists no detectado** en rutas estándar.\n\n"
            "Instálalo con:\n"
            "```bash\n# Opción A: apt (Kali/Parrot)\nsudo apt-get install -y seclists\n\n"
            "# Opción B: git clone (cualquier distro)\ngit clone --depth=1 https://github.com/danielmiessler/SecLists ~/seclists\n```",
        )

    # ── Catálogo de wordlists por tipo ─────────────────────────────────────
    st.markdown("### 📚 Catálogo de Wordlists Disponibles")
    all_wls = get_all_available_wordlists()

    type_labels = {
        "dir":       "📁 Directorios",
        "file":      "📄 Archivos",
        "subdomain": "🌐 Subdominios DNS",
        "vhost":     "🏠 VHosts",
        "fuzzing":   "💥 Fuzzing / Payloads",
    }

    # Filtrar por búsqueda
    def wl_matches(wl: dict) -> bool:
        if not search_query:
            return True
        q = search_query.lower()
        return (
            q in wl["label"].lower()
            or q in wl["path"].lower()
            or any(q in t for t in wl.get("tags", []))
        )

    for wl_type, label in type_labels.items():
        wls = [w for w in all_wls.get(wl_type, []) if wl_matches(w)]
        if not wls:
            continue

        with st.expander(f"{label}  —  {len(wls)} disponibles", expanded=(wl_type == "dir")):
            for idx, wl in enumerate(wls):
                # Clave única: hash(tipo + índice + ruta) — evita colisiones
                # cuando la misma wordlist aparece en múltiples categorías
                uid = hashlib.md5(f"{wl_type}_{idx}_{wl['path']}".encode()).hexdigest()[:10]
                _render_wordlist_card(wl, uid)
                if idx < len(wls) - 1:
                    st.markdown(
                        "<hr style='margin:4px 0; border-color:#21262d;'>",
                        unsafe_allow_html=True,
                    )

    # ── Browser de árbol de directorios ────────────────────────────────────
    if sl_root:
        st.divider()
        st.markdown("### 🗂️ Browser de SecLists")
        _render_seclists_browser(sl_root)
    elif DIRB_ROOT.exists():
        st.divider()
        st.markdown("### 🗂️ Browser — dirb/wordlists (fallback)")
        _render_seclists_browser(DIRB_ROOT)


def _render_wordlist_card(wl: dict, uid: str = ""):
    """
    Renderiza una tarjeta de wordlist con preview y copia de ruta.

    Args:
        wl:  dict con label, path, line_count, size_kb, description, tags
        uid: identificador único externo (hash) para evitar keys duplicadas
             cuando la misma ruta aparece en múltiples categorías.
    """
    if not uid:
        uid = hashlib.md5(wl['path'].encode()).hexdigest()[:10]

    preview_key = f"wl_preview_{uid}"

    col1, col2, col3 = st.columns([5, 1, 1])

    with col1:
        # Ruta truncada para evitar desborde horizontal
        path_display = wl['path']
        if len(path_display) > 70:
            path_display = "…" + path_display[-67:]

        st.markdown(
            f"<div style='overflow:hidden; white-space:nowrap; text-overflow:ellipsis;'>"
            f"<b>{wl['label']}</b></div>"
            f"<div style='color:#8b949e; font-family:monospace; font-size:0.72rem; "
            f"overflow:hidden; white-space:nowrap; text-overflow:ellipsis; "
            f"max-width:100%;' title='{wl['path']}'>{path_display}</div>",
            unsafe_allow_html=True,
        )
        st.caption(
            f"📊 {wl['line_count']:,} líneas · {wl['size_kb']} KB"
            + (f" · {wl['description'][:60]}" if wl.get('description') else "")
        )

    with col2:
        if st.button("👁️", key=f"prev_{uid}", use_container_width=True, help="Ver primeras líneas"):
            # Toggle
            st.session_state[preview_key] = not st.session_state.get(preview_key, False)

    with col3:
        st.download_button(
            "📋",
            data=wl["path"],
            file_name="wordlist_path.txt",
            mime="text/plain",
            key=f"ruta_{uid}",
            help=f"Descargar ruta: {wl['path']}",
            use_container_width=True,
        )

    # Preview bajo demanda (toggle)
    if st.session_state.get(preview_key, False):
        try:
            lines = []
            with open(wl["path"], "r", errors="ignore") as f:
                for i, line in enumerate(f):
                    if i >= 50:
                        break
                    if line.strip():
                        lines.append(line.rstrip())
            st.code(
                "\n".join(lines) + f"\n\n… ({wl['line_count']:,} líneas total)",
                language="text",
            )
            # Ruta completa para copiar
            st.code(wl["path"], language="bash")
            if st.button("✖ Cerrar", key=f"close_{uid}"):
                st.session_state[preview_key] = False
                st.rerun()
        except Exception as e:
            st.warning(f"⚠️ No se pudo leer la wordlist: `{e}`")


def _render_seclists_browser(root: Path):
    """Browser interactivo del árbol de directorios de SecLists."""

    # Selector de directorio raíz
    try:
        top_dirs = sorted([d for d in root.iterdir() if d.is_dir() and not d.name.startswith(".")])
    except PermissionError:
        st.error(f"❌ Sin permisos de lectura en `{root}`")
        return

    if not top_dirs:
        st.info("Directorio vacío.")
        return

    dir_options = {d.name: d for d in top_dirs}
    dir_options["📂 [Raíz]"] = root

    sel_dir_key = st.selectbox(
        "Directorio",
        options=list(dir_options.keys()),
        key="seclists_browser_dir",
    )
    current_dir = dir_options[sel_dir_key]

    # Sub-directorios
    try:
        sub_dirs = sorted([d for d in current_dir.iterdir() if d.is_dir() and not d.name.startswith(".")])
        txt_files = sorted([f for f in current_dir.iterdir() if f.is_file() and f.suffix.lower() in (".txt", ".lst", ".wordlist")])
    except PermissionError:
        st.error(f"Sin permisos en `{current_dir}`")
        return

    col_tree, col_view = st.columns([2, 3])

    with col_tree:
        # Sub-directorios
        if sub_dirs:
            st.markdown(f"**📁 Sub-directorios ({len(sub_dirs)}):**")
            sub_options = {d.name: d for d in sub_dirs}
            sel_sub = st.selectbox(
                "Sub-dir",
                options=["— (ver archivos aquí)"] + list(sub_options.keys()),
                key="seclists_browser_subdir",
                label_visibility="collapsed",
            )
            if sel_sub != "— (ver archivos aquí)":
                subdir_path = sub_options[sel_sub]
                try:
                    sub_files = sorted([
                        f for f in subdir_path.iterdir()
                        if f.is_file() and f.suffix.lower() in (".txt", ".lst", ".wordlist")
                    ])
                    txt_files = sub_files
                except Exception:
                    pass

        # Lista de archivos
        if txt_files:
            st.markdown(f"**📄 Archivos ({len(txt_files)}):**")
            file_options = {f.name: f for f in txt_files[:100]}
            sel_file_key = st.selectbox(
                "Archivo",
                options=list(file_options.keys()),
                key="seclists_browser_file",
                label_visibility="collapsed",
            )
            selected_file = file_options[sel_file_key]
        else:
            selected_file = None
            st.info("Sin archivos .txt en este directorio.")

    with col_view:
        if selected_file:
            fsize_kb = round(selected_file.stat().st_size / 1024, 1)
            try:
                line_count = sum(1 for _ in open(selected_file, "rb"))
            except Exception:
                line_count = 0

            st.markdown(
                f"**`{selected_file.name}`**  ·  {fsize_kb} KB  ·  {line_count:,} líneas"
            )
            st.code(str(selected_file), language="bash")

            # Botones de acción
            ba1, ba2, ba3 = st.columns(3)
            with ba1:
                n_preview = st.number_input("Líneas a ver", min_value=10, max_value=200, value=50, step=10, key="preview_lines")
            with ba2:
                st.markdown("<br>", unsafe_allow_html=True)
                st.download_button(
                    "📋 Copiar ruta",
                    data=str(selected_file),
                    file_name="ruta.txt",
                    mime="text/plain",
                    key="browser_copy_path",
                    use_container_width=True,
                )
            with ba3:
                st.markdown("<br>", unsafe_allow_html=True)
                show_preview = st.button("👁️ Ver contenido", key="browser_preview", use_container_width=True)

            if show_preview or st.session_state.get("browser_show_preview"):
                st.session_state["browser_show_preview"] = True
                try:
                    preview_lines = []
                    with open(selected_file, "r", errors="ignore") as pf:
                        for i, line in enumerate(pf):
                            if i >= n_preview:
                                break
                            if line.strip():
                                preview_lines.append(line.rstrip())
                    st.code(
                        "\n".join(preview_lines) + f"\n\n... ({line_count:,} líneas total)",
                        language="text",
                    )
                    if st.button("✖ Cerrar", key="close_browser_preview"):
                        st.session_state["browser_show_preview"] = False
                        st.rerun()
                except Exception as e:
                    st.warning(f"⚠️ No se pudo leer: `{e}`")


# ─────────────────────────────────────────────────────────────────────────────
# Tab 3 — Gestión de Repos
# ─────────────────────────────────────────────────────────────────────────────

def _render_repos_tab():
    """Interfaz para clonar/actualizar repositorios externos."""

    st.markdown("### 📦 Gestión de Repositorios")

    git_bin = shutil.which("git")
    if not git_bin:
        st.error("❌ **git no encontrado.** `sudo apt-get install git`")
        return

    # ── Repos registrados en DB ────────────────────────────────────────────
    st.markdown("#### 🗄️ Repositorios en Base de Datos")
    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("SELECT * FROM arsenal_repos ORDER BY last_synced DESC NULLS LAST")
        db_repos = [dict(r) for r in cur.fetchall()]
        conn.close()
    except Exception as e:
        st.error(f"Error al leer repos: `{e}`")
        db_repos = []

    if db_repos:
        df = pd.DataFrame([{
            "Nombre":     r["name"],
            "Estado":     {"synced":"✅","pending":"⏳","failed":"❌","partial":"🟡"}.get(r["sync_status"],"?") + " " + r["sync_status"],
            "Archivos":   r["total_files"],
            "Tamaño MB":  r["size_mb"],
            "Último sync":r.get("last_synced","—")[:16].replace("T"," ") if r.get("last_synced") else "—",
            "Ruta local": r["local_path"],
        } for r in db_repos])
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("Sin repositorios registrados aún.", icon="📦")

    st.divider()

    # ── Clonar repo predefinido ────────────────────────────────────────────
    st.markdown("#### ➕ Clonar Repositorio")

    repo_options = {r["name"]: r for r in KNOWN_REPOS}
    repo_options["✏️ URL personalizada"] = None

    c1, c2 = st.columns([2, 2])
    with c1:
        sel_repo_name = st.selectbox(
            "Repositorio conocido",
            options=list(repo_options.keys()),
            key="repo_selector",
        )

    selected_repo = repo_options[sel_repo_name]

    with c2:
        if selected_repo:
            repo_url = st.text_input(
                "URL del repositorio",
                value=selected_repo["url"],
                key="repo_url",
                disabled=True,
            )
            dest_path = st.text_input(
                "Ruta de destino",
                value=selected_repo["local_path"],
                key="repo_dest",
            )
            repo_desc = selected_repo["description"]
            repo_name_str = selected_repo["name"]
        else:
            repo_url = st.text_input(
                "URL del repositorio",
                placeholder="https://github.com/user/repo",
                key="repo_url_custom",
            )
            dest_path = st.text_input(
                "Ruta de destino",
                value=str(GLOBAL_DIR / "custom_repo"),
                key="repo_dest_custom",
            )
            repo_name_str = st.text_input("Nombre del repo", placeholder="mi-repo", key="repo_name_custom")
            repo_desc = ""

    # Info del repo
    if selected_repo:
        st.caption(f"ℹ️ {repo_desc}")

    # Verificar si ya existe
    dest_path_obj = Path(dest_path) if dest_path else None
    already_exists = dest_path_obj and dest_path_obj.exists() and any(dest_path_obj.iterdir())

    col_btn1, col_btn2, col_btn3 = st.columns(3)

    with col_btn1:
        clone_btn = st.button(
            "⬇️ CLONAR" if not already_exists else "🔄 ACTUALIZAR (pull)",
            use_container_width=True,
            type="primary",
            key="repo_clone_btn",
            disabled=(not repo_url or not dest_path),
        )

    with col_btn2:
        if already_exists:
            delete_btn = st.button(
                "🗑️ Eliminar repo local",
                use_container_width=True,
                key="repo_delete_btn",
            )
            if delete_btn:
                try:
                    import shutil as sh
                    sh.rmtree(dest_path_obj)
                    st.success(f"✅ Repo eliminado: `{dest_path}`")
                    st.rerun()
                except Exception as e:
                    st.error(f"❌ No se pudo eliminar: `{e}`")

    with col_btn3:
        depth = st.number_input("Profundidad (--depth)", min_value=0, max_value=100, value=1,
                                 help="0 = clone completo, 1 = shallow (rápido)", key="repo_depth")

    if already_exists:
        st.info(f"ℹ️ El repo ya existe en `{dest_path}`. El botón ejecutará `git pull`.", icon="📦")

    if not clone_btn:
        # ── Repos detectados automáticamente ──────────────────────────────
        _render_auto_detected_repos()
        return

    # ── Validaciones ───────────────────────────────────────────────────────
    if not repo_url or not repo_url.startswith(("http://", "https://", "git@")):
        st.error("❌ URL de repositorio inválida.")
        return

    if not dest_path:
        st.error("❌ Ruta de destino vacía.")
        return

    dest_path_obj = Path(dest_path)

    # ── Ejecutar ──────────────────────────────────────────────────────────
    st.markdown("### ⚡ Sincronizando Repositorio")
    progress = st.progress(0, text="Preparando...")
    log_area  = st.empty()

    try:
        if already_exists:
            # Git pull
            cmd = [git_bin, "-C", str(dest_path_obj), "pull", "--rebase"]
            progress.progress(10, text="Ejecutando git pull...")
        else:
            # Git clone
            dest_path_obj.parent.mkdir(parents=True, exist_ok=True)
            cmd = [git_bin, "clone"]
            if depth > 0:
                cmd += ["--depth", str(depth)]
            cmd += [repo_url, str(dest_path_obj)]
            progress.progress(10, text=f"Clonando {repo_url}...")

        log_area.code(" ".join(cmd), language="bash")

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )

        progress.progress(85, text="Procesando resultados...")
        output_text = (result.stdout + "\n" + result.stderr).strip()
        log_area.code(output_text[-1500:] or "(sin salida)", language="bash")

        if result.returncode != 0:
            # Capturar errores de red descriptivamente
            err_lower = result.stderr.lower()
            if any(s in err_lower for s in ["could not resolve", "network", "connection", "fatal: repository"]):
                raise ConnectionError(result.stderr[-400:])
            raise subprocess.CalledProcessError(result.returncode, cmd, result.stderr)

        progress.progress(90, text="Registrando en base de datos...")

        # Contar archivos y tamaño
        dest_path_obj2 = Path(dest_path)
        txt_files = list(dest_path_obj2.rglob("*.txt")) if dest_path_obj2.exists() else []
        total_files = len(list(dest_path_obj2.rglob("*"))) if dest_path_obj2.exists() else 0
        try:
            total_size_mb = round(
                sum(f.stat().st_size for f in dest_path_obj2.rglob("*") if f.is_file()) / (1024*1024), 1
            )
        except Exception:
            total_size_mb = 0.0

        # Registrar en DB
        try:
            conn = get_connection()
            conn.execute("""
                INSERT INTO arsenal_repos (name, repo_url, local_path, description,
                                           last_synced, sync_status, total_files, size_mb)
                VALUES (?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S','now'),'synced',?,?)
                ON CONFLICT(name) DO UPDATE SET
                    local_path  = excluded.local_path,
                    last_synced = excluded.last_synced,
                    sync_status = 'synced',
                    total_files = excluded.total_files,
                    size_mb     = excluded.size_mb
            """, (
                repo_name_str or dest_path_obj.name,
                repo_url,
                str(dest_path_obj),
                repo_desc,
                total_files,
                total_size_mb,
            ))
            conn.commit()
            conn.close()
        except Exception as db_err:
            st.warning(f"⚠️ Repo clonado pero error al registrar en DB: `{db_err}`")

        progress.progress(100, text="✅ Completado.")
        st.success(
            f"✅ **{'Actualizado' if already_exists else 'Clonado'} exitosamente:**\n\n"
            f"- Ruta: `{dest_path}`\n"
            f"- Archivos: {total_files:,}\n"
            f"- Tamaño: {total_size_mb} MB"
        )
        st.rerun()

    except ConnectionError as e:
        progress.progress(100, text="❌ Error de red.")
        st.error(
            f"❌ **Falla de red: No se pudo sincronizar el arsenal global.**\n\n"
            f"Causas posibles:\n"
            f"- Sin conexión a internet\n"
            f"- Repositorio caído o URL incorrecta\n"
            f"- Firewall bloqueando GitHub\n\n"
            f"**Detalle:** `{str(e)[:300]}`"
        )
        _update_repo_status_db(repo_name_str or "unknown", "failed", str(e)[:200])

    except subprocess.TimeoutExpired:
        progress.progress(100, text="❌ Timeout.")
        st.error("⏱️ **Timeout tras 5 minutos.** El repositorio es muy grande o la conexión es lenta.")
        _update_repo_status_db(repo_name_str or "unknown", "failed", "timeout")

    except subprocess.CalledProcessError as e:
        progress.progress(100, text="❌ Error de git.")
        st.error(
            f"❌ **Falla de red: No se pudo sincronizar el arsenal global.**\n\n"
            f"Error de git (código {e.returncode}):\n"
            f"```\n{str(e.stderr or e)[:400]}\n```"
        )
        _update_repo_status_db(repo_name_str or "unknown", "failed", str(e)[:200])

    except Exception as e:
        progress.progress(100, text="❌ Error inesperado.")
        st.error(f"❌ Error inesperado: `{type(e).__name__}: {e}`")


def _update_repo_status_db(name: str, status: str, error: str = ""):
    try:
        conn = get_connection()
        conn.execute("""
            UPDATE arsenal_repos SET sync_status=?, error_message=?
            WHERE name=?
        """, (status, error, name))
        conn.commit()
        conn.close()
    except Exception:
        pass


def _render_auto_detected_repos():
    """Muestra repos detectados automáticamente en el sistema."""
    st.divider()
    st.markdown("#### 🔍 Repos Detectados en el Sistema")

    found = []

    # SecLists en varias rutas posibles
    sl_root = get_seclists_root()
    if sl_root:
        found.append({
            "Nombre": "SecLists",
            "Ruta": str(sl_root),
            "Estado": "✅ Disponible",
        })

    # dirb
    if DIRB_ROOT.exists():
        found.append({
            "Nombre": "dirb/wordlists",
            "Ruta": str(DIRB_ROOT),
            "Estado": "✅ Disponible",
        })

    # Arsenal global
    if GLOBAL_DIR.exists():
        for child in GLOBAL_DIR.iterdir():
            if child.is_dir() and not child.name.startswith("."):
                found.append({
                    "Nombre": child.name,
                    "Ruta": str(child),
                    "Estado": "✅ Clonado",
                })

    if found:
        st.dataframe(pd.DataFrame(found), use_container_width=True, hide_index=True)
    else:
        st.info("No se detectaron repos adicionales.", icon="📦")


# ─────────────────────────────────────────────────────────────────────────────
# Render principal
# ─────────────────────────────────────────────────────────────────────────────

def render():
    from modules.lang_utils import t

    # ── Header ────────────────────────────────────────────────────────────
    st.markdown(f"""
    <h1 style="font-family:'JetBrains Mono',monospace; color:#00ff00;
               font-size:1.8rem; margin-bottom:0.2rem;">
        {t("🗡️ Arsenal", "🗡️ Arsenal")}
    </h1>
    <p style="color:#8b949e; font-family:'Inter',sans-serif; margin-top:0;">
        {t("Local cheat sheets, SecLists wordlists, and payload repository management.", "Cheat sheets locales, wordlists de SecLists y gestión de repositorios de payloads.")}
    </p>
    <hr>
    """, unsafe_allow_html=True)

    # ── KPIs del Arsenal ──────────────────────────────────────────────────
    local_files  = _load_local_files()
    all_wls      = get_all_available_wordlists()
    total_wls    = sum(len(v) for v in all_wls.values())

    try:
        conn = get_connection()
        cur  = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM arsenal_repos WHERE sync_status='synced'")
        synced_repos = cur.fetchone()[0]
        conn.close()
    except Exception:
        synced_repos = 0

    sl_root    = get_seclists_root()
    sl_files   = len(list(sl_root.rglob("*.txt"))) if sl_root else 0

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("📄 Cheat Sheets",   len(local_files))
    k2.metric("📚 Wordlists",       total_wls)
    k3.metric("📦 Repos Sincronizados", synced_repos)
    k4.metric("🗂️ Archivos SecLists", f"{sl_files:,}" if sl_files else "—")

    st.divider()

    # ── Barra de Omni-Search ───────────────────────────────────────────────
    search_query = st.text_input(
        "🔍  OMNI-SEARCH — Filtra cheat sheets, wordlists y payloads en tiempo real",
        placeholder="xss · sqli · lfi · ssti · privesc · rockyou · raft · discovery...",
        key="arsenal_search",
        label_visibility="visible",
    )

    if search_query:
        st.caption(f"Filtrando por: **`{search_query}`** — resultados actualizados en tiempo real")

    # ── Tabs ───────────────────────────────────────────────────────────────
    tab_local, tab_global, tab_repos = st.tabs([
        f"📄  Local  ({len(local_files)} cheat sheets)",
        f"📚  Global  ({total_wls} wordlists)",
        "📦  Repositorios",
    ])

    with tab_local:
        _render_local_tab(search_query)

    with tab_global:
        _render_global_tab(search_query)

    with tab_repos:
        _render_repos_tab()
