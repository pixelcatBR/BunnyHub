"""
BunnyHub - liga e desliga serviços por uma interface de coelho.

Como usar:
    pip install flask
    python3 bunnyhub.py
Depois abre http://localhost:5000 (ou http://IP-DA-MAQUINA:5000 de outro aparelho).
Os serviços ficam salvos em services.json, na mesma pasta deste arquivo.
"""

import json
import os
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path

from flask import Flask, jsonify, request

HOST = "0.0.0.0"
PORT = 5000

BASE = Path(__file__).resolve().parent
DATA_FILE = BASE / "services.json"

app = Flask(__name__)
lock = threading.Lock()
procs = {}  # id -> Popen (só dos serviços ligados por esta execução do BunnyHub)


# ---------- persistência ----------

def load_services():
    if not DATA_FILE.exists():
        return []
    try:
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def save_services(items):
    DATA_FILE.write_text(
        json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8"
    )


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
    parts = shlex.split(item["command"])
    exe = shutil.which(parts[0])
    if not exe:
        return f"'{parts[0]}' não foi encontrado no PATH."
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


# ---------- API ----------

@app.get("/api/services")
def list_services():
    with lock:
        return jsonify([public_view(s) for s in load_services()])


@app.post("/api/services")
def add_service():
    body = request.get_json(silent=True) or {}
    command = (body.get("command") or "").strip()
    name = (body.get("name") or "").strip()
    if not command:
        return jsonify(error="Digite o executável."), 400
    try:
        parts = shlex.split(command)
    except ValueError:
        return jsonify(error="Aspas abertas no comando."), 400
    if not parts or not shutil.which(parts[0]):
        return jsonify(error=f"'{parts[0] if parts else command}' não está no PATH."), 400

    with lock:
        items = load_services()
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
        status = 400 if error else 200
        return jsonify(service=public_view(item), error=error), status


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


# ---------- interface ----------

HTML = r"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BunnyHub</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🐰</text></svg>">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Fredoka:wght@400;500;600;700&display=swap">
<style>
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

header { text-align: center; padding-top: 28px; }
.bunny { width: 150px; height: auto; display: block; margin: 0 auto -6px; overflow: visible; }
.ear { transform-box: fill-box; transform-origin: 50% 100%; transition: transform .6s cubic-bezier(.3,1.5,.5,1); }
.ear.left  { transform: rotate(-58deg); }
.ear.right { transform: rotate(58deg); }
body.awake .ear.left, body.awake .ear.right { transform: rotate(0deg); }
.ear.left  { transform-origin: 60% 100%; }
.ear.right { transform-origin: 40% 100%; }
body.awake .eyes-closed { display: none; }
body:not(.awake) .eyes-open { display: none; }

h1 { font-size: 2.4rem; margin: 0; font-weight: 700; letter-spacing: -.01em; }
.tagline { margin: 4px 0 0; color: var(--ink-soft); font-size: 1.05rem; }

.panel {
  background: var(--fur);
  border-radius: 28px;
  padding: 22px;
  margin-top: 22px;
  border: 2px solid var(--line);
}
.panel h2 { margin: 0 0 14px; font-size: 1.15rem; font-weight: 600; }

form { display: grid; gap: 10px; grid-template-columns: 1fr; }
@media (min-width: 560px) { form { grid-template-columns: 1fr 1.6fr auto; } }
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
<div class="wrap">
  <header>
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
    <h1>BunnyHub</h1>
    <p class="tagline">Deixa dormindo o que tu não está usando.</p>
  </header>

  <section class="panel">
    <h2>Adicionar serviço</h2>
    <form id="add-form">
      <div>
        <label for="name">Nome (opcional)</label>
        <input id="name" placeholder="Meu servidor web" autocomplete="off">
      </div>
      <div>
        <label for="command">Executável do PATH</label>
        <input id="command" placeholder="python3 -m http.server 9000" autocomplete="off" required>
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

<script>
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
    sw.setAttribute("role", "switch");
    sw.setAttribute("aria-checked", String(s.running));
    sw.setAttribute("aria-label", (s.running ? "Desligar " : "Ligar ") + s.name);
    sw.onclick = async () => {
      sw.disabled = true;
      say("");
      const r = await fetch(`/api/services/${s.id}/toggle`, { method: "POST" });
      const data = await r.json();
      if (data.error) say(data.error);
      refresh();
    };

    const del = el("button", "del", "Remover");
    del.onclick = async () => {
      if (!confirm(`Remover "${s.name}"? Se estiver rodando, ele será desligado.`)) return;
      await fetch(`/api/services/${s.id}`, { method: "DELETE" });
      refresh();
    };

    li.append(info, sw, del);
    list.appendChild(li);
  }
}

async function refresh() {
  try {
    const r = await fetch("/api/services");
    render(await r.json());
  } catch (e) {
    say("Perdi a conexão com o servidor.");
  }
}

document.getElementById("add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = document.getElementById("name").value;
  const command = document.getElementById("command").value;
  const r = await fetch("/api/services", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, command }),
  });
  const data = await r.json();
  if (!r.ok) { say(data.error); return; }
  say("");
  ev.target.reset();
  refresh();
});

refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


@app.get("/")
def index():
    return HTML


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, debug=False)
    
