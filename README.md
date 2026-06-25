# ⚔️ Siege Mapper

> **Tactical Recon & Enumeration Platform** — For Authorized Use Only

Aplicación web local construida con Python 3 + Streamlit para automatizar las fases de reconocimiento, enumeración y gestión de payloads en auditorías de Ethical Hacking.

---

## 🚀 Instalación

```bash
# 1. Clonar / entrar al directorio
cd SiegeMapper

# 2. Instalar dependencias
pip3 install -r requirements.txt

# 3. Instalar Nmap (si no está)
sudo apt-get install -y nmap
```

## ▶️ Ejecución

```bash
# Con privilegios root (recomendado — habilita SYN scan, OS detection, NSE)
sudo streamlit run app.py

# Sin root (funcionalidades limitadas — Arsenal y recon web básico)
streamlit run app.py
```

La app se abre en `http://localhost:8501`

---

## 📂 Estructura del Proyecto

```
SiegeMapper/
├── .streamlit/config.toml   # Dark theme (#0e1117 / #00ff00)
├── modules/
│   ├── dashboard.py         # 🗺️  Mapa de Asedio (grafo Pyvis)
│   ├── scanner.py           # 📡  Escaneo de Infraestructura (Nmap)
│   ├── web_recon.py         # 🕸️  Reconocimiento Web (ffuf/gobuster)
│   └── arsenal.py           # 🗡️  Arsenal (payloads/wordlists)
├── arsenal/
│   ├── local/               # Tus cheatsheets (.md/.txt)
│   └── global/              # Repos clonados (SecLists, etc.)
├── data/
│   ├── siege_mapper.db      # SQLite — base de datos principal
│   └── siege_mapper.log     # Log de operaciones
├── scans/
│   ├── xml/                 # Output XML de Nmap
│   └── json/                # Output JSON de ffuf/gobuster
├── exports/                 # Reportes exportados
├── database.py              # Schema + helpers SQLite
├── app.py                   # Entry point Streamlit
└── requirements.txt
```

---

## 🗄️ Schema de Base de Datos

| Tabla | Descripción |
|---|---|
| `engagements` | Agrupa cada pentest/auditoría |
| `hosts` | IPs vivas descubiertas |
| `ports` | Puertos con estado y servicio |
| `vulnerabilities` | CVEs/hallazgos por puerto |
| `web_enum` | Resultados de ffuf/gobuster |
| `scans` | Auditoría de cada ejecución |
| `arsenal_repos` | Repos de wordlists clonados |
| `notes` | Notas libres del analista |

---

## ⚖️ Legal

Esta herramienta es para uso exclusivo en sistemas sobre los que tienes **autorización explícita** por escrito. El uso no autorizado contra sistemas ajenos es ilegal.
