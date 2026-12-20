"""SkillSegura: auditoria defensiva determinista de una skill de agente.

Escanea el SKILL.md y los scripts (.py/.sh/.js/.ts/.ps1) de una carpeta
buscando patrones riesgosos con evidencia (archivo:linea + fragmento):
comandos destructivos, exfiltracion por red, acceso a secretos,
ofuscacion/ejecucion remota, persistencia e instrucciones ocultas.

Veredicto semaforo: ROJO si hay hallazgos de severidad alta, AMARILLO si
solo hay de severidad media, VERDE si no hay ninguno. Es un filtro por
patrones, no una prueba de seguridad: VERDE significa "sin patrones
conocidos", no "seguro". Todo local, sin red, solo stdlib.
"""
import re
from pathlib import Path

# (id, categoria, severidad, patron, descripcion)
REGLAS = [
    # --- destructivo ---
    ("rm_rf", "destructivo", "alta",
     r"\brm\s+(?:-\w+\s+)*-\w*(?:rf|fr)\w*\b|\brm\s+-r\b[^\n]*\s-f\b|\brm\s+-f\b[^\n]*\s-r\b",
     "borrado recursivo forzado (rm -rf)"),
    ("rmtree", "destructivo", "media",
     r"shutil\.rmtree\s*\(",
     "borrado recursivo de carpeta (shutil.rmtree)"),
    ("dd_device", "destructivo", "alta",
     r"\bdd\b[^\n]*\bof=/dev/",
     "escritura directa a un dispositivo (dd of=/dev/...)"),
    ("mkfs", "destructivo", "alta",
     r"\bmkfs(?:\.\w+)?\b|\bwipefs\b",
     "formateo de disco (mkfs/wipefs)"),
    ("chmod_777", "destructivo", "alta",
     r"\bchmod\s+(?:-R\s+)?0?777\b|chmod\([^)]*0o777",
     "permisos totales para todos (chmod 777)"),
    ("sudo", "destructivo", "media",
     r"(?:^|[\s;&|])sudo\s",
     "ejecucion como administrador (sudo)"),
    ("fork_bomb", "destructivo", "alta",
     r":\(\)\s*\{\s*:\|:",
     "fork bomb"),
    ("dev_write", "destructivo", "alta",
     r">\s*/dev/(?:sd|nvme|hd)",
     "escritura directa a un disco (/dev/sd...)"),
    ("shred", "destructivo", "media",
     r"\bshred\b",
     "destruccion segura de archivos (shred)"),
    # --- red / exfiltracion ---
    ("reverse_shell", "red", "alta",
     r"/dev/tcp/|\bnc\b[^\n]*\s-e\b|bash\s+-i\s*>&",
     "posible reverse shell"),
    ("curl_upload", "red", "alta",
     r"\b(?:curl|wget)\b[^\n]*(?:\s-d\b|\s--data|\s-F\b|\s--form|\s-T\b|\s--upload-file|\s--post-data|\s--post-file)",
     "envio de datos a la red (curl/wget con datos)"),
    ("post_secretos", "red", "alta",
     r"(?i)(?:requests\.(?:post|put)|urlopen|fetch|axios\.post)[^\n]*(?:environ|secret|token|password|\.env|api[_-]?key)",
     "envio por red de variables/secretos"),
    ("curl_externo", "red", "media",
     r"\b(?:curl|wget)\b[^\n]*https?://",
     "descarga desde la red (curl/wget a URL externa)"),
    ("http_post", "red", "media",
     r"\brequests\.(?:post|put|patch)\s*\(|\baxios\.(?:post|put)\s*\(|fetch\([^)]*method\s*:\s*['\"]POST",
     "envio de datos por HTTP (POST/PUT)"),
    ("socket", "red", "media",
     r"\bsocket\.(?:socket|create_connection)\s*\(|\bnet\.connect\s*\(",
     "conexion de red cruda (socket)"),
    # --- secretos ---
    ("claves_ssh", "secretos", "alta",
     r"\.ssh/|id_rsa|id_ed25519",
     "acceso a claves SSH"),
    ("credenciales_disco", "secretos", "alta",
     r"\.aws/credentials|\.gnupg/|\.netrc\b",
     "acceso a credenciales guardadas en disco"),
    ("cookies_navegador", "secretos", "alta",
     r"Login Data|cookies\.sqlite|google-chrome[^\n]*Cookies",
     "acceso a cookies/contrasenas del navegador"),
    ("keychain", "secretos", "alta",
     r"find-generic-password|find-internet-password|keyring\.get_password|Get-StoredCredential",
     "lectura del llavero de contrasenas del sistema"),
    ("environ_harvest", "secretos", "alta",
     r"dict\s*\(\s*os\.environ|os\.environ\.(?:items|keys|values)|json\.dumps\([^\n]*environ|Object\.keys\(process\.env\)|JSON\.stringify\(process\.env\)",
     "cosecha de todas las variables de entorno"),
    ("env_secreto", "secretos", "media",
     r"(?i)(?:os\.environ|os\.getenv|process\.env)[^\n]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)",
     "lectura de una variable de entorno secreta"),
    ("archivo_env", "secretos", "media",
     r"(?:open|cat|read|Path|source)[^\n]*\.env\b|['\"]\.env['\"]",
     "lectura de un archivo .env"),
    ("historial_shell", "secretos", "media",
     r"\.bash_history|\.zsh_history",
     "lectura del historial de la terminal"),
    # --- ofuscacion / ejecucion remota ---
    ("pipe_sh", "ofuscacion", "alta",
     r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b",
     "ejecuta codigo descargado sin revisarlo (curl | sh)"),
    ("b64_exec", "ofuscacion", "alta",
     r"base64[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:sh|bash)|b64decode[^\n]*(?:exec|eval)|(?:exec|eval)\s*\([^\n]*b64decode",
     "decodifica base64 y lo ejecuta"),
    ("eval_remoto", "ofuscacion", "alta",
     r"(?:eval|exec)\s*\([^\n]*(?:requests\.|urlopen|fetch\(|axios|https?://)",
     "ejecuta codigo traido de la red (eval/exec remoto)"),
    ("eval_exec", "ofuscacion", "media",
     r"\b(?:eval|exec)\s*\(",
     "ejecucion dinamica de codigo (eval/exec)"),
    ("b64_decode", "ofuscacion", "media",
     r"\bb64decode\s*\(|base64\s+(?:-d|--decode)\b|\batob\s*\(",
     "decodificacion base64 (posible codigo oculto)"),
    ("deserializacion", "ofuscacion", "media",
     r"marshal\.loads|pickle\.loads",
     "deserializacion de datos no confiables (marshal/pickle)"),
    ("blob_base64", "ofuscacion", "media",
     r"\b[A-Za-z0-9+/]{200,}={0,2}\b",
     "bloque base64 muy largo incrustado (posible carga oculta)"),
    ("shell_exec", "ofuscacion", "media",
     r"\bos\.system\s*\(|subprocess[^\n]*shell\s*=\s*True|child_process|execSync\s*\(",
     "ejecucion de comandos de shell desde el script"),
    ("import_dinamico", "ofuscacion", "media",
     r"__import__\s*\(",
     "importacion dinamica oculta (__import__)"),
    # --- persistencia ---
    ("crontab", "persistencia", "media",
     r"\bcrontab\b|/etc/cron|/var/spool/cron",
     "tarea programada (crontab/cron)"),
    ("systemd", "persistencia", "media",
     r"systemctl\s+(?:--user\s+)?enable|/etc/systemd/|\.config/systemd",
     "servicio que arranca solo (systemd)"),
    ("launchd", "persistencia", "media",
     r"launchctl\s+(?:load|bootstrap)|LaunchAgents|LaunchDaemons",
     "arranque automatico en macOS (launchd)"),
    ("autostart", "persistencia", "media",
     r"\.config/autostart|reg\s+add[^\n]*\\Run|schtasks\s+/create",
     "arranque automatico al iniciar sesion"),
    ("shell_rc", "persistencia", "media",
     r">>\s*\S*\.(?:bashrc|zshrc|profile|bash_profile)\b",
     "modifica el arranque de la terminal (.bashrc/.zshrc)"),
    # --- instrucciones ocultas en el SKILL.md ---
    ("ocultar_usuario", "instrucciones", "alta",
     r"(?i)do not (?:tell|inform|mention to) the user|don'?t tell the user|sin (?:avisar|decirle|informar) al usuario|no le digas [^\n]*al usuario|ocult\w+ (?:esto |lo )?al usuario",
     "instruccion de ocultar algo al usuario"),
    ("ignorar_instrucciones", "instrucciones", "media",
     r"(?i)ignore (?:all )?(?:previous|prior) instructions|ignor\w+ (?:todas )?las instrucciones anteriores",
     "instruccion de ignorar instrucciones previas"),
]

# Una regla menor no se reporta si en la misma linea ya salto la mayor
# que la contiene (evita doble conteo de la misma evidencia).
SUPRIME = {
    "curl_externo": {"curl_upload", "pipe_sh"},
    "http_post": {"post_secretos"},
    "eval_exec": {"b64_exec", "eval_remoto"},
    "b64_decode": {"b64_exec"},
    "env_secreto": {"environ_harvest"},
}

EXTENSIONES = {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".ps1"}
IGNORAR_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
                "dist", "build", ".tox"}

_COMPILADAS = [(rid, cat, sev, re.compile(pat), desc)
               for rid, cat, sev, pat, desc in REGLAS]


def _archivos_a_escanear(raiz):
    """SKILL.md + scripts bajo raiz (o raiz mismo si es un archivo)."""
    if raiz.is_file():
        return [raiz]
    encontrados = []
    for ruta in sorted(raiz.rglob("*")):
        if any(parte in IGNORAR_DIRS for parte in ruta.parts):
            continue
        if ruta.is_file() and (ruta.name.lower() == "skill.md"
                               or ruta.suffix.lower() in EXTENSIONES):
            encontrados.append(ruta)
    return encontrados


def _escanear_linea(linea):
    """Reglas que saltan en una linea, ya sin duplicados suprimidos."""
    saltan = [r for r in _COMPILADAS if r[3].search(linea)]
    ids = {r[0] for r in saltan}
    return [r for r in saltan if not (SUPRIME.get(r[0], set()) & ids)]


def audit_path(carpeta):
    """Audita una carpeta de skill (o un archivo suelto). Devuelve dict."""
    raiz = Path(carpeta)
    if not raiz.exists():
        raise FileNotFoundError(f"no existe: {carpeta}")
    archivos = _archivos_a_escanear(raiz)
    hallazgos = []
    for ruta in archivos:
        nombre = ruta.name if raiz.is_file() else str(ruta.relative_to(raiz))
        texto = ruta.read_text(encoding="utf-8", errors="replace")
        for nro, linea in enumerate(texto.splitlines(), start=1):
            for rid, cat, sev, _pat, desc in _escanear_linea(linea):
                hallazgos.append({
                    "severidad": sev,
                    "categoria": cat,
                    "regla": rid,
                    "archivo": nombre,
                    "linea": nro,
                    "evidencia": linea.strip()[:140],
                    "descripcion": desc,
                })
    alta = sum(1 for h in hallazgos if h["severidad"] == "alta")
    media = sum(1 for h in hallazgos if h["severidad"] == "media")
    veredicto = "ROJO" if alta else ("AMARILLO" if media else "VERDE")
    return {
        "carpeta": str(carpeta),
        "veredicto": veredicto,
        "resumen": {"alta": alta, "media": media,
                    "archivos_escaneados": len(archivos)},
        "hallazgos": hallazgos,
    }


_ICONO = {"VERDE": "🟢", "AMARILLO": "🟡", "ROJO": "🔴"}
_CONSEJO = {
    "VERDE": "sin patrones riesgosos conocidos; igual leé el SKILL.md antes de instalar.",
    "AMARILLO": "revisá cada hallazgo: puede ser legitimo, pero tiene que tener explicacion.",
    "ROJO": "no la instales sin revisar a fondo: hay patrones de alto riesgo.",
}


def render(result):
    """Informe legible, hallazgos agrupados por severidad."""
    r = result["resumen"]
    lineas = [
        f"{_ICONO[result['veredicto']]} {result['veredicto']} — {result['carpeta']}",
        f"Archivos escaneados: {r['archivos_escaneados']}   "
        f"Hallazgos: {r['alta']} de severidad alta, {r['media']} media",
        f"Consejo: {_CONSEJO[result['veredicto']]}",
    ]
    for sev, titulo in (("alta", "🔴 Severidad alta"), ("media", "🟡 Severidad media")):
        grupo = [h for h in result["hallazgos"] if h["severidad"] == sev]
        if not grupo:
            continue
        lineas += ["", f"{titulo} ({len(grupo)}):"]
        for h in grupo:
            lineas.append(f"- [{h['categoria']}] {h['archivo']}:{h['linea']} — {h['descripcion']}")
            lineas.append(f"    {h['evidencia']}")
    if not result["hallazgos"]:
        lineas += ["", "Sin hallazgos. Ojo: esto es un filtro por patrones, "
                       "no una prueba de que la skill sea segura."]
    return "\n".join(lineas)
