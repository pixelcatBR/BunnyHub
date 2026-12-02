"""
BunnyHub - liga e desliga serviços por uma interface de coelho (agora com login).

Como usar:
    pip install flask
    python3 bunnyhub.py

No primeiro acesso (quando ainda não existe nenhuma conta), o terminal mostra um
código de setup. Abre http://localhost:5000, digita o código e cria o administrador.

Arquivos criados na mesma pasta (todos com permissão 600, só o teu usuário lê):
    users.json     -> usuário e HASH da senha (a senha em si nunca é salva)
    secret.key     -> chave que assina os cookies de sessão
    services.json  -> os serviços cadastrados

Esqueceu a senha? Apaga o users.json e reinicia: o setup volta a aparecer.

Variáveis opcionais:
    BUNNYHUB_HOST   (padrão 0.0.0.0)
    BUNNYHUB_PORT   (padrão 5000)
    BUNNYHUB_HTTPS=1  -> use quando estiver atrás de HTTPS (cookie só trafega em HTTPS)
"""

import hmac
import html
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path

from flask import Flask, Response, g, jsonify, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

HOST = os.environ.get("BUNNYHUB_HOST", "0.0.0.0")
PORT = int(os.environ.get("BUNNYHUB_PORT", "5000"))
USE_HTTPS = os.environ.get("BUNNYHUB_HTTPS") == "1"

BASE = Path(__file__).resolve().parent
SERVICES_FILE = BASE / "services.json"
USERS_FILE = BASE / "users.json"
SECRET_FILE = BASE / "secret.key"

MAX_SERVICES = 100
MAX_FAILS = 5          # erros seguidos antes de bloquear
LOCK_SECONDS = 60      # tempo de bloqueio
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD = 10
MAX_PASSWORD = 128


# ---------- arquivos privados ----------

def write_private(path, data):
    """Grava de forma atômica e com permissão 600 (só o dono lê e escreve)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def get_secret_key():
    if SECRET_FILE.exists():
        key = SECRET_FILE.read_bytes()
        if len(key) >= 32:
            return key
    key = secrets.token_bytes(48)
    write_private(SECRET_FILE, key)
    return key


# ---------- app ----------

app = Flask(__name__)
app.secret_key = get_secret_key()
app.config.update(
    SESSION_COOKIE_NAME="bunnyhub_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=USE_HTTPS,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)

lock = threading.Lock()        # serviços
auth_lock = threading.Lock()   # usuários
procs = {}                     # id -> Popen (serviços ligados nesta execução)


# ---------- usuários ----------

def load_users():
    if not USERS_FILE.exists():
        return []
    try:
        data = json.loads(USERS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_users(users):
    write_private(USERS_FILE, json.dumps(users, indent=2, ensure_ascii=False))


def users_exist():
    return bool(load_users())


def find_user(username):
    for u in load_users():
        if hmac.compare_digest(u["username"].lower(), str(username).lower()):
            return u
    return None


# hash falso: usado para gastar o mesmo tempo quando o usuário não existe
DUMMY_HASH = generate_password_hash(secrets.token_hex(8))

_setup_token = None


def get_setup_token():
    """Código que só quem enxerga o terminal conhece; protege o setup inicial."""
    global _setup_token
    if _setup_token is None:
        _setup_token = secrets.token_urlsafe(9)
        print_setup_hint()
    return _setup_token


def print_setup_hint():
    print("\n" + "=" * 56)
    print(" BunnyHub: nenhum administrador criado ainda.")
    print(f" Abre http://localhost:{PORT}/setup")
    print(f" Código de setup: {_setup_token}")
    print("=" * 56 + "\n", flush=True)


# ---------- proteção contra tentativas em massa ----------

_fails = {}


def lock_wait(key):
    entry = _fails.get(key)
    if entry and entry["until"] > time.time():
        return int(entry["until"] - time.time()) + 1
    return 0


def register_fail(key):
    if len(_fails) > 1000:
        now = time.time()
        for k in [k for k, v in _fails.items() if v["until"] < now and v["count"] == 0]:
            _fails.pop(k, None)
    e = _fails.setdefault(key, {"count": 0, "until": 0})
    e["count"] += 1
    if e["count"] >= MAX_FAILS:
        e["until"] = time.time() + LOCK_SECONDS
        e["count"] = 0


def clear_fails(key):
    _fails.pop(key, None)


# ---------- persistência dos serviços ----------

def load_services():
    if not SERVICES_FILE.exists():
        return []
    try:
        return json.loads(SERVICES_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def save_services(items):
    write_private(SERVICES_FILE, json.dumps(items, indent=2, ensure_ascii=False))


# ---------- controle de processos ----------

def is_alive(item):
    proc = procs.get(item["id"])
    if proc is not None:
        return proc.poll() is None
    pid = item.get("pid")
    if not pid:
        return False
    try:
        os.kill(pid, 0)  # não mata nada, só testa se o processo existe
        return True
    except OSError:
        return False


def start_service(item):
    if is_alive(item):
        return None
    try:
        parts = shlex.split(item["command"])
    except ValueError:
        return "Comando inválido."
    exe = shutil.which(parts[0]) if parts else None
    if not exe:
        return f"'{parts[0] if parts else ''}' não foi encontrado no PATH."
    try:
        proc = subprocess.Popen(
            [exe] + parts[1:],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,  # grupo próprio: dá pra desligar com os filhos
        )
    except OSError as e:
        return f"Não consegui ligar: {e}"
    procs[item["id"]] = proc
    item["pid"] = proc.pid
    return None


def stop_service(item):
    pid = item.get("pid")
    if pid and is_alive(item):
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(30):  # espera até 3 segundos ele sair sozinho
            if not is_alive(item):
                break
            time.sleep(0.1)
        else:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc = procs.get(item["id"])
            if proc:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
    procs.pop(item["id"], None)
    item["pid"] = None


def public_view(item):
    running = is_alive(item)
    return {
        "id": item["id"],
        "name": item["name"],
        "command": item["command"],
        "running": running,
        "pid": item.get("pid") if running else None,
    }


# ---------- segurança: CSRF, rotas protegidas, cabeçalhos ----------

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
PUBLIC_ENDPOINTS = {"login_page", "login_post", "setup_page", "setup_post"}


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.before_request
def guard():
    g.nonce = secrets.token_urlsafe(16)

    # 1) Toda requisição que altera algo precisa do token CSRF da sessão.
    if request.method in UNSAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            return jsonify(error="Sessão expirada. Recarrega a página."), 403

    # 2) Tudo, exceto login e setup, exige usuário logado (e que ainda exista).
    endpoint = request.endpoint
    if endpoint is None or endpoint in PUBLIC_ENDPOINTS:
        return None
    username = session.get("user")
    if username and find_user(username):
        return None
    session.pop("user", None)
    if request.path.startswith("/api/"):
        return jsonify(error="Faça login."), 401
    return redirect("/login" if users_exist() else "/setup")


@app.after_request
def secure_headers(resp):
    nonce = getattr(g, "nonce", "")
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------- API (protegida pelo guard) ----------

@app.get("/api/services")
def list_services():
    with lock:
        return jsonify([public_view(s) for s in load_services()])


@app.post("/api/services")
def add_service():
    body = request.get_json(silent=True) or {}
    command = str(body.get("command") or "").strip()
    name = str(body.get("name") or "").strip()
    if not command:
        return jsonify(error="Digite o executável."), 400
    if len(command) > 500 or len(name) > 60:
        return jsonify(error="Texto muito longo."), 400
    try:
        parts = shlex.split(command)
    except ValueError:
        return jsonify(error="Aspas abertas no comando."), 400
    if not parts or not shutil.which(parts[0]):
        return jsonify(error=f"'{parts[0] if parts else command}' não está no PATH."), 400

    with lock:
        items = load_services()
        if len(items) >= MAX_SERVICES:
            return jsonify(error="Limite de serviços atingido."), 400
        item = {
            "id": uuid.uuid4().hex[:8],
            "name": name or parts[0],
            "command": command,
            "pid": None,
        }
        items.append(item)
        save_services(items)
        return jsonify(public_view(item)), 201


@app.post("/api/services/<sid>/toggle")
def toggle_service(sid):
    with lock:
        items = load_services()
        item = next((s for s in items if s["id"] == sid), None)
        if not item:
            return jsonify(error="Serviço não encontrado."), 404
        error = None
        if is_alive(item):
            stop_service(item)
        else:
            error = start_service(item)
        save_services(items)
        return jsonify(service=public_view(item), error=error), (400 if error else 200)


@app.delete("/api/services/<sid>")
def remove_service(sid):
    with lock:
        items = load_services()
        item = next((s for s in items if s["id"] == sid), None)
        if not item:
            return jsonify(error="Serviço não encontrado."), 404
        stop_service(item)
        save_services([s for s in items if s["id"] != sid])
        return jsonify(ok=True)


# ---------- login, setup e logout ----------

@app.get("/setup")
def setup_page():
    if users_exist():
        return redirect("/login")
    get_setup_token()
    return render("Primeiro acesso", SETUP_BODY, SETUP_SCRIPT)


@app.post("/setup")
def setup_post():
    ip = request.remote_addr or "?"
    key = f"setup:{ip}"
    wait = lock_wait(key)
    if wait:
        return jsonify(error=f"Muitas tentativas. Tenta de novo em {wait}s."), 429

    body = request.get_json(silent=True) or {}
    token = str(body.get("token") or "").strip()
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    confirm = str(body.get("confirm") or "")

    with auth_lock:
        if users_exist():
            return jsonify(error="O administrador já foi criado."), 403
        if not hmac.compare_digest(token, get_setup_token()):
            register_fail(key)
            return jsonify(error="Código de setup incorreto. Ele aparece no terminal."), 403
        if not USERNAME_RE.match(username):
            return jsonify(error="Usuário: 3 a 32 caracteres (letras, números, _ . -)."), 400
        if len(password) < MIN_PASSWORD:
            return jsonify(error=f"A senha precisa ter pelo menos {MIN_PASSWORD} caracteres."), 400
        if len(password) > MAX_PASSWORD:
            return jsonify(error=f"A senha pode ter no máximo {MAX_PASSWORD} caracteres."), 400
        if password.lower() == username.lower():
            return jsonify(error="A senha não pode ser igual ao usuário."), 400
        if password != confirm:
            return jsonify(error="As senhas não são iguais."), 400

        save_users([{
            "username": username,
            "password_hash": generate_password_hash(password),
            "role": "admin",
            "created_at": int(time.time()),
        }])

    global _setup_token
    _setup_token = None
    clear_fails(key)
    session.clear()
    session["user"] = username
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(ok=True)


@app.get("/login")
def login_page():
    if not users_exist():
        return redirect("/setup")
    if session.get("user") and find_user(session["user"]):
        return redirect("/")
    return render("Entrar", LOGIN_BODY, LOGIN_SCRIPT)


@app.post("/login")
def login_post():
    ip = request.remote_addr or "?"
    key = f"login:{ip}"
    wait = lock_wait(key)
    if wait:
        return jsonify(error=f"Muitas tentativas. Tenta de novo em {wait}s."), 429

    body = request.get_json(silent=True) or {}
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")

    user = find_user(username) if USERNAME_RE.match(username) else None
    too_long = len(password) > MAX_PASSWORD
    # Sempre confere um hash (mesmo sem usuário) para não revelar se o usuário existe.
    hash_ok = check_password_hash(
        user["password_hash"] if user else DUMMY_HASH, "" if too_long else password
    )
    if not (user and hash_ok and not too_long):
        register_fail(key)
        return jsonify(error="Usuário ou senha incorretos."), 401

    clear_fails(key)
    session.clear()  # sessão nova a cada login (evita fixação de sessão)
    session["user"] = user["username"]
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify(ok=True)


@app.post("/logout")
def logout_post():
    session.clear()
    return jsonify(ok=True)


# ---------- interface ----------

LAYOUT = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf" content="__CSRF__">
<meta name="robots" content="noindex">
<title>__TITLE__ - BunnyHub</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🐰</text></svg>">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Fredoka:wght@400;500;600;700&display=swap">
<style nonce="__NONCE__">
:root {
  --fur: #fdfaff;
  --meadow: #e8e1f6;
  --ear: #f4a3bd;
  --carrot: #ff8a2b;
  --grass: #4fb26a;
  --ink: #3a2d4d;
  --ink-soft: #7a6b91;
  --line: #d6cbe8;
  --font: "Fredoka", "Nunito", "Quicksand", ui-rounded, system-ui, sans-serif;
}
* { box-sizing: border-box; }
html { background: var(--meadow); }
body {
  margin: 0;
  font-family: var(--font);
  color: var(--ink);
  min-height: 100vh;
  padding: 0 16px 48px;
}
.wrap { max-width: 640px; margin: 0 auto; }
.narrow { max-width: 440px; }

header { text-align: center; padding-top: 28px; }
.bunny { width: 150px; height: auto; display: block; margin: 0 auto -6px; overflow: visible; }
.ear { transform-box: fill-box; transition: transform .6s cubic-bezier(.3,1.5,.5,1); }
.ear.left  { transform-origin: 60% 100%; transform: rotate(-58deg); }
.ear.right { transform-origin: 40% 100%; transform: rotate(58deg); }
body.awake .ear.left, body.awake .ear.right { transform: rotate(0deg); }
body.awake .eyes-closed { display: none; }
body:not(.awake) .eyes-open { display: none; }

h1 { font-size: 2.4rem; margin: 0; font-weight: 700; letter-spacing: -.01em; }
.tagline { margin: 4px 0 0; color: var(--ink-soft); font-size: 1.05rem; }
.topbar { display: flex; justify-content: center; align-items: center; gap: 8px; margin-top: 10px; color: var(--ink-soft); font-size: .95rem; }
.link-btn { font: inherit; background: none; border: 0; color: var(--carrot); cursor: pointer; text-decoration: underline; padding: 4px 8px; border-radius: 10px; }

.panel {
  background: var(--fur);
  border-radius: 28px;
  padding: 22px;
  margin-top: 22px;
  border: 2px solid var(--line);
}
.panel h2 { margin: 0 0 14px; font-size: 1.15rem; font-weight: 600; }
.hint { margin: -6px 0 14px; color: var(--ink-soft); font-size: .92rem; }

form { display: grid; gap: 12px; grid-template-columns: 1fr; }
@media (min-width: 560px) { #add-form { grid-template-columns: 1fr 1.6fr auto; gap: 10px; } }
label { display: block; font-size: .85rem; color: var(--ink-soft); margin: 0 0 4px 6px; }
input {
  width: 100%;
  font: inherit;
  color: var(--ink);
  background: #fff;
  border: 2px solid var(--line);
  border-radius: 16px;
  padding: 11px 14px;
}
input::placeholder { color: #b5a9c8; }
input:focus-visible, button:focus-visible { outline: 3px solid var(--carrot); outline-offset: 2px; }
.add-btn {
  align-self: end;
  font: inherit; font-weight: 600;
  background: var(--carrot); color: #fff;
  border: 0; border-radius: 16px;
  padding: 12px 20px; cursor: pointer;
}
.add-btn:hover { filter: brightness(1.06); }
.add-btn:active { transform: translateY(1px); }
.add-btn:disabled { opacity: .6; cursor: wait; }
.msg { min-height: 1.3em; margin: 10px 6px 0; font-size: .92rem; color: #c2345f; }

.counter { color: var(--ink-soft); font-weight: 400; font-size: .95rem; }
ul { list-style: none; margin: 0; padding: 0; }
li {
  display: flex; align-items: center; gap: 14px;
  padding: 14px 4px;
  border-top: 2px dashed var(--line);
}
li:first-child { border-top: 0; }
.info { flex: 1; min-width: 0; }
.name { font-weight: 600; font-size: 1.1rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cmd { color: var(--ink-soft); font-size: .88rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.state { font-size: .85rem; margin-top: 2px; color: var(--ink-soft); }
li.on .state { color: var(--grass); font-weight: 500; }

.switch {
  position: relative; width: 62px; height: 34px; flex: none;
  border: 0; border-radius: 34px; cursor: pointer;
  background: var(--line);
  transition: background .25s;
}
.switch::after {
  content: "🥕"; position: absolute; top: 3px; left: 3px;
  width: 28px; height: 28px; border-radius: 50%;
  background: #fff; display: grid; place-items: center; font-size: 16px;
  transition: transform .25s cubic-bezier(.3,1.4,.5,1);
}
li.on .switch { background: var(--grass); }
li.on .switch::after { transform: translateX(28px); }
.switch:disabled { opacity: .6; cursor: wait; }

.del {
  flex: none; background: none; border: 0; cursor: pointer;
  color: var(--ink-soft); font: inherit; font-size: .85rem;
  padding: 8px; border-radius: 10px;
}
.del:hover { color: #c2345f; background: #fbe9f0; }
.empty { text-align: center; color: var(--ink-soft); padding: 18px 8px 6px; }

@media (prefers-reduced-motion: reduce) {
  .ear, .switch, .switch::after { transition: none; }
}
</style>
</head>
<body>
__BODY__
<script nonce="__NONCE__">
const CSRF = document.querySelector('meta[name="csrf"]').content;

async function api(url, method = "GET", body) {
  const opts = { method, credentials: "same-origin", headers: { "X-CSRF-Token": CSRF } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(url, opts);
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401 && location.pathname === "/") location.href = "/login";
  return { ok: r.ok, status: r.status, data };
}
__SCRIPT__
</script>
</body>
</html>
"""

BUNNY = """
<svg class="bunny" viewBox="0 0 200 190" aria-hidden="true">
  <g class="ear left">
    <ellipse cx="68" cy="62" rx="20" ry="58" fill="#fff" stroke="#d6cbe8" stroke-width="4"/>
    <ellipse cx="68" cy="66" rx="9" ry="40" fill="#f4a3bd"/>
  </g>
  <g class="ear right">
    <ellipse cx="132" cy="62" rx="20" ry="58" fill="#fff" stroke="#d6cbe8" stroke-width="4"/>
    <ellipse cx="132" cy="66" rx="9" ry="40" fill="#f4a3bd"/>
  </g>
  <ellipse cx="100" cy="140" rx="62" ry="46" fill="#fff" stroke="#d6cbe8" stroke-width="4"/>
  <g class="eyes-open">
    <circle cx="78" cy="132" r="6" fill="#3a2d4d"/>
    <circle cx="122" cy="132" r="6" fill="#3a2d4d"/>
    <circle cx="80" cy="130" r="2" fill="#fff"/>
    <circle cx="124" cy="130" r="2" fill="#fff"/>
  </g>
  <g class="eyes-closed" fill="none" stroke="#3a2d4d" stroke-width="4" stroke-linecap="round">
    <path d="M70 133 q8 7 16 0"/>
    <path d="M114 133 q8 7 16 0"/>
  </g>
  <ellipse cx="100" cy="148" rx="7" ry="5" fill="#f4a3bd"/>
  <path d="M100 153 v6 M100 159 q-8 8 -15 2 M100 159 q8 8 15 2" fill="none" stroke="#3a2d4d" stroke-width="3" stroke-linecap="round"/>
  <circle cx="62" cy="150" r="8" fill="#f4a3bd" opacity=".45"/>
  <circle cx="138" cy="150" r="8" fill="#f4a3bd" opacity=".45"/>
</svg>
"""

MAIN_BODY = """
<div class="wrap">
  <header>
    __BUNNY__
    <h1>BunnyHub</h1>
    <p class="tagline">Deixa dormindo o que tu não está usando.</p>
    <div class="topbar">
      <span>Logado como <strong>__USER__</strong></span>
      <button class="link-btn" id="logout" type="button">Sair</button>
    </div>
  </header>

  <section class="panel">
    <h2>Adicionar serviço</h2>
    <form id="add-form">
      <div>
        <label for="name">Nome (opcional)</label>
        <input id="name" placeholder="Meu servidor web" maxlength="60" autocomplete="off">
      </div>
      <div>
        <label for="command">Executável do PATH</label>
        <input id="command" placeholder="python3 -m http.server 9000" maxlength="500" autocomplete="off" required>
      </div>
      <button class="add-btn" type="submit">Adicionar</button>
    </form>
    <div class="msg" id="msg" role="status"></div>
  </section>

  <section class="panel">
    <h2>Serviços <span class="counter" id="counter"></span></h2>
    <ul id="list"></ul>
  </section>
</div>
"""

MAIN_SCRIPT = r"""
const list = document.getElementById("list");
const msg = document.getElementById("msg");
const counter = document.getElementById("counter");

function say(text) { msg.textContent = text || ""; }

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function render(services) {
  const running = services.filter(s => s.running).length;
  document.body.classList.toggle("awake", running > 0);
  counter.textContent = services.length ? `${running} de ${services.length} ligados` : "";
  list.replaceChildren();

  if (!services.length) {
    list.appendChild(el("div", "empty", "Nenhum serviço ainda. Adiciona um executável acima."));
    return;
  }

  for (const s of services) {
    const li = el("li", s.running ? "on" : "");
    const info = el("div", "info");
    info.append(
      el("div", "name", s.name),
      el("div", "cmd", s.command),
      el("div", "state", s.running ? `Rodando (PID ${s.pid})` : "Parado")
    );

    const sw = el("button", "switch");
    sw.type = "button";
    sw.setAttribute("role", "switch");
    sw.setAttribute("aria-checked", String(s.running));
    sw.setAttribute("aria-label", (s.running ? "Desligar " : "Ligar ") + s.name);
    sw.onclick = async () => {
      sw.disabled = true;
      say("");
      const r = await api(`/api/services/${s.id}/toggle`, "POST");
      if (r.data.error) say(r.data.error);
      refresh();
    };

    const del = el("button", "del", "Remover");
    del.type = "button";
    del.onclick = async () => {
      if (!confirm(`Remover "${s.name}"? Se estiver rodando, ele será desligado.`)) return;
      await api(`/api/services/${s.id}`, "DELETE");
      refresh();
    };

    li.append(info, sw, del);
    list.appendChild(li);
  }
}

async function refresh() {
  try {
    const r = await api("/api/services");
    if (r.ok) render(r.data);
  } catch (e) {
    say("Perdi a conexão com o servidor.");
  }
}

document.getElementById("add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const r = await api("/api/services", "POST", {
    name: document.getElementById("name").value,
    command: document.getElementById("command").value,
  });
  if (!r.ok) { say(r.data.error || "Não consegui adicionar."); return; }
  say("");
  ev.target.reset();
  refresh();
});

document.getElementById("logout").addEventListener("click", async () => {
  await api("/logout", "POST");
  location.href = "/login";
});

refresh();
setInterval(refresh, 3000);
"""

LOGIN_BODY = """
<div class="wrap narrow">
  <header>
    __BUNNY__
    <h1>BunnyHub</h1>
    <p class="tagline">Entra pra acordar os serviços.</p>
  </header>
  <section class="panel">
    <h2>Entrar</h2>
    <form id="login-form">
      <div>
        <label for="username">Usuário</label>
        <input id="username" autocomplete="username" maxlength="32" required autofocus>
      </div>
      <div>
        <label for="password">Senha</label>
        <input id="password" type="password" autocomplete="current-password" maxlength="128" required>
      </div>
      <button class="add-btn" type="submit">Entrar</button>
    </form>
    <div class="msg" id="msg" role="alert"></div>
  </section>
</div>
"""

LOGIN_SCRIPT = r"""
const msg = document.getElementById("msg");
document.getElementById("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  msg.textContent = "";
  const btn = ev.target.querySelector("button");
  btn.disabled = true;
  const r = await api("/login", "POST", {
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
  });
  if (r.ok) { location.href = "/"; return; }
  msg.textContent = r.data.error || "Não consegui entrar.";
  document.getElementById("password").value = "";
  btn.disabled = false;
});
"""

SETUP_BODY = """
<div class="wrap narrow">
  <header>
    __BUNNY__
    <h1>BunnyHub</h1>
    <p class="tagline">Primeiro acesso: cria o administrador.</p>
  </header>
  <section class="panel">
    <h2>Criar administrador</h2>
    <p class="hint">O código de setup apareceu no terminal onde o BunnyHub está rodando.</p>
    <form id="setup-form">
      <div>
        <label for="token">Código de setup</label>
        <input id="token" autocomplete="off" required autofocus>
      </div>
      <div>
        <label for="username">Usuário</label>
        <input id="username" autocomplete="username" minlength="3" maxlength="32" required>
      </div>
      <div>
        <label for="password">Senha (mínimo 10 caracteres)</label>
        <input id="password" type="password" autocomplete="new-password" minlength="10" maxlength="128" required>
      </div>
      <div>
        <label for="confirm">Repete a senha</label>
        <input id="confirm" type="password" autocomplete="new-password" maxlength="128" required>
      </div>
      <button class="add-btn" type="submit">Criar e entrar</button>
    </form>
    <div class="msg" id="msg" role="alert"></div>
  </section>
</div>
"""

SETUP_SCRIPT = r"""
const msg = document.getElementById("msg");
document.getElementById("setup-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  msg.textContent = "";
  const btn = ev.target.querySelector("button");
  btn.disabled = true;
  const r = await api("/setup", "POST", {
    token: document.getElementById("token").value,
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
    confirm: document.getElementById("confirm").value,
  });
  if (r.ok) { location.href = "/"; return; }
  msg.textContent = r.data.error || "Não consegui criar o administrador.";
  btn.disabled = false;
});
"""


def render(title, body, script):
    page = (
        LAYOUT.replace("__BODY__", body)
        .replace("__SCRIPT__", script)
        .replace("__BUNNY__", BUNNY)
        .replace("__TITLE__", html.escape(title))
        .replace("__USER__", html.escape(session.get("user", "")))
        .replace("__NONCE__", g.nonce)
        .replace("__CSRF__", csrf_token())
    )
    return Response(page, mimetype="text/html")


@app.get("/")
def index():
    return render("Painel", MAIN_BODY, MAIN_SCRIPT)


if __name__ == "__main__":
    if not users_exist():
        get_setup_token()
    app.run(host=HOST, port=PORT, debug=False)
