import os
import json
import time
import hashlib
import secrets
import threading
from datetime import datetime
from flask import Flask, jsonify, request, render_template_string
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)

MONITOR_DIR = "protected_files"
KEY_FILE = "vault.key"
BASELINE_FILE = "baseline.json"
LOG_FILE = "fim_alerts.log"

os.makedirs(MONITOR_DIR, exist_ok=True)

monitor_running = False
monitor_thread = None
lock = threading.Lock()


def log_alert(level, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] [{level}] {message}"
    with lock:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(entry + "\n")


def sha256_hash(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_directory():
    hashes = {}
    for root, _, files in os.walk(MONITOR_DIR):
        for name in files:
            path = os.path.join(root, name)
            hashes[path] = sha256_hash(path)
    return hashes


def monitor_loop():
    global monitor_running
    while monitor_running:
        if os.path.exists(BASELINE_FILE):
            with lock:
                with open(BASELINE_FILE, "r", encoding="utf-8") as f:
                    baseline = json.load(f)
            current = scan_directory()
            changed = False

            for path, current_hash in current.items():
                if path not in baseline:
                    log_alert("NEW FILE", f"{path} added to monitored directory")
                    baseline[path] = current_hash
                    changed = True
                elif baseline[path] != current_hash:
                    log_alert("MODIFIED", f"{path} failed SHA-256 verification")
                    baseline[path] = current_hash
                    changed = True

            for path in list(baseline.keys()):
                if path not in current:
                    log_alert("DELETED", f"{path} was removed")
                    del baseline[path]
                    changed = True

            if changed:
                with lock:
                    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
                        json.dump(baseline, f, indent=4)
        time.sleep(2)


HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Aegis Vault & File Integrity Monitor</title>
<style>
  :root {
    --bg: #F8F6F1;
    --card: #FFFFFF;
    --ink: #141414;
    --muted: #6E6A63;
    --border: #E6E0D4;
    --gold: #A8894B;
    --danger: #9B2C2C;
    --success: #22543D;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    padding: 36px 24px;
    line-height: 1.5;
  }
  .container { max-width: 1080px; margin: 0 auto; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    border-bottom: 1px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 28px;
  }
  h1 {
    font-family: Georgia, "Times New Roman", serif;
    font-size: 28px;
    font-weight: 500;
    letter-spacing: 0.4px;
  }
  .subtitle { color: var(--muted); font-size: 13px; letter-spacing: 1px; text-transform: uppercase; margin-top: 4px; }
  .badge {
    font-size: 12px;
    padding: 6px 14px;
    border-radius: 2px;
    border: 1px solid var(--border);
    background: var(--card);
    letter-spacing: 0.8px;
    text-transform: uppercase;
  }
  .badge.active { border-color: var(--success); color: var(--success); }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 16px;
    margin-bottom: 28px;
  }
  .stat-card {
    background: var(--card);
    border: 1px solid var(--border);
    padding: 20px;
  }
  .stat-label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); }
  .stat-value { font-family: Georgia, serif; font-size: 24px; margin-top: 6px; }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 28px;
  }
  button, .upload-btn {
    background: var(--ink);
    color: #FFF;
    border: 1px solid var(--ink);
    padding: 10px 18px;
    font-size: 13px;
    letter-spacing: 0.5px;
    cursor: pointer;
    transition: 0.2s;
  }
  button:hover, .upload-btn:hover { background: var(--gold); border-color: var(--gold); }
  button.outline { background: transparent; color: var(--ink); }
  button.outline:hover { background: var(--ink); color: #FFF; }
  button.small { padding: 5px 10px; font-size: 12px; }
  .grid { display: grid; grid-template-columns: 1.3fr 1fr; gap: 24px; }
  .panel {
    background: var(--card);
    border: 1px solid var(--border);
    padding: 24px;
  }
  .panel h2 {
    font-family: Georgia, serif;
    font-size: 18px;
    font-weight: 500;
    margin-bottom: 16px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); padding-bottom: 10px; border-bottom: 1px solid var(--border); }
  td { padding: 12px 0; border-bottom: 1px solid #F0ECE3; vertical-align: middle; }
  .hash { font-family: Consolas, monospace; font-size: 11px; color: var(--muted); }
  .logs {
    font-family: Consolas, monospace;
    font-size: 12px;
    max-height: 360px;
    overflow-y: auto;
    background: #141414;
    color: #E8E4DC;
    padding: 16px;
  }
  .log-line { margin-bottom: 8px; word-break: break-all; }
  .log-alert { color: #F5B7B1; }
  .log-ok { color: #D4B475; }
  #fileInput { display: none; }
  @media (max-width: 820px) {
    .stats { grid-template-columns: repeat(2, 1fr); }
    .grid { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Aegis Vault & Integrity Monitor</h1>
      <div class="subtitle">AES-256-GCM Encryption &bull; SHA-256 Real-Time FIM</div>
    </div>
    <div id="monitorBadge" class="badge">Monitor: Idle</div>
  </header>

  <div class="stats">
    <div class="stat-card">
      <div class="stat-label">Vault Key</div>
      <div id="keyStatus" class="stat-value">Missing</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Protected Files</div>
      <div id="fileCount" class="stat-value">0</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Baseline Status</div>
      <div id="baselineStatus" class="stat-value">Not Set</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Logged Events</div>
      <div id="logCount" class="stat-value">0</div>
    </div>
  </div>

  <div class="controls">
    <button onclick="apiPost('/api/generate-key')">Generate AES-256 Key</button>
    <button onclick="apiPost('/api/baseline')">Create SHA-256 Baseline</button>
    <button id="toggleBtn" class="outline" onclick="toggleMonitor()">Start Real-Time Monitor</button>
    <label class="upload-btn outline" for="fileInput">Upload File to Vault</label>
    <input type="file" id="fileInput" onchange="uploadFile(this)">
    <button class="outline" onclick="apiPost('/api/clear-logs')">Clear Logs</button>
  </div>

  <div class="grid">
    <div class="panel">
      <h2>Monitored Directory (protected_files)</h2>
      <table>
        <thead>
          <tr>
            <th>File</th>
            <th>SHA-256 (Prefix)</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="fileTable"></tbody>
      </table>
    </div>

    <div class="panel">
      <h2>Live Security & Integrity Logs</h2>
      <div id="logBox" class="logs">No events recorded yet.</div>
    </div>
  </div>
</div>

<script>
async function refresh() {
  const res = await fetch('/api/status');
  const data = await res.json();

  document.getElementById('keyStatus').textContent = data.key_exists ? 'Active (256-bit)' : 'Missing';
  document.getElementById('fileCount').textContent = data.files.length;
  document.getElementById('baselineStatus').textContent = data.baseline_exists ? 'Indexed' : 'Not Set';
  document.getElementById('logCount').textContent = data.logs.length;

  const badge = document.getElementById('monitorBadge');
  const btn = document.getElementById('toggleBtn');
  if (data.monitor_running) {
    badge.textContent = 'Monitor: Active';
    badge.classList.add('active');
    btn.textContent = 'Stop Monitor';
  } else {
    badge.textContent = 'Monitor: Idle';
    badge.classList.remove('active');
    btn.textContent = 'Start Real-Time Monitor';
  }

  const tbody = document.getElementById('fileTable');
  tbody.innerHTML = data.files.length ? data.files.map(f => `
    <tr>
      <td>${f.name}</td>
      <td class="hash">${f.hash.slice(0, 18)}...</td>
      <td>
        ${f.name.endsWith('.enc')
          ? `<button class="small outline" onclick="cryptoAction('/api/decrypt', '${f.name}')">Decrypt</button>`
          : `<button class="small" onclick="cryptoAction('/api/encrypt', '${f.name}')">Encrypt</button>`}
      </td>
    </tr>
  `).join('') : '<tr><td colspan="3" style="color:#6E6A63;">No files in protected_files.</td></tr>';

  const logBox = document.getElementById('logBox');
  if (data.logs.length) {
    logBox.innerHTML = data.logs.slice().reverse().map(line => {
      const cls = (line.includes('MODIFIED') || line.includes('DELETED') || line.includes('NEW FILE') || line.includes('ALERT'))
        ? 'log-line log-alert' : 'log-line log-ok';
      return `<div class="${cls}">${line}</div>`;
    }).join('');
  } else {
    logBox.innerHTML = 'No events recorded yet.';
  }
}

async function apiPost(url) {
  await fetch(url, { method: 'POST' });
  refresh();
}

async function toggleMonitor() {
  await fetch('/api/monitor/toggle', { method: 'POST' });
  refresh();
}

async function cryptoAction(url, filename) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ filename })
  });
  const data = await res.json();
  if (data.error) alert(data.error);
  refresh();
}

async function uploadFile(input) {
  if (!input.files.length) return;
  const form = new FormData();
  form.append('file', input.files[0]);
  await fetch('/api/upload', { method: 'POST', body: form });
  input.value = '';
  refresh();
}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML)


@app.route("/api/status")
def status():
    files = []
    for name in sorted(os.listdir(MONITOR_DIR)):
        path = os.path.join(MONITOR_DIR, name)
        if os.path.isfile(path):
            files.append({"name": name, "hash": sha256_hash(path)})

    logs = []
    if os.path.exists(LOG_FILE):
        with lock:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                logs = [line.strip() for line in f if line.strip()]

    return jsonify({
        "key_exists": os.path.exists(KEY_FILE),
        "baseline_exists": os.path.exists(BASELINE_FILE),
        "monitor_running": monitor_running,
        "files": files,
        "logs": logs[-50:]
    })


@app.route("/api/generate-key", methods=["POST"])
def generate_key():
    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    log_alert("VAULT", "New AES-256-GCM key generated")
    return jsonify({"status": "ok"})


@app.route("/api/encrypt", methods=["POST"])
def encrypt_file():
    if not os.path.exists(KEY_FILE):
        return jsonify({"error": "Generate an AES-256 key first."}), 400
    filename = os.path.basename(request.json.get("filename", ""))
    filepath = os.path.join(MONITOR_DIR, filename)
    if not os.path.isfile(filepath):
        return jsonify({"error": "File not found."}), 404
    with open(KEY_FILE, "rb") as f:
        key = f.read()
    with open(filepath, "rb") as f:
        data = f.read()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    out_path = filepath + ".enc"
    with open(out_path, "wb") as f:
        f.write(nonce + ciphertext)
    log_alert("ENCRYPTED", f"{filename} -> {filename}.enc")
    return jsonify({"status": "ok"})


@app.route("/api/decrypt", methods=["POST"])
def decrypt_file():
    if not os.path.exists(KEY_FILE):
        return jsonify({"error": "Vault key missing."}), 400
    filename = os.path.basename(request.json.get("filename", ""))
    filepath = os.path.join(MONITOR_DIR, filename)
    if not os.path.isfile(filepath):
        return jsonify({"error": "File not found."}), 404
    with open(KEY_FILE, "rb") as f:
        key = f.read()
    with open(filepath, "rb") as f:
        raw = f.read()
    try:
        plaintext = AESGCM(key).decrypt(raw[:12], raw[12:], None)
        out_name = filename.replace(".enc", ".dec")
        with open(os.path.join(MONITOR_DIR, out_name), "wb") as f:
            f.write(plaintext)
        log_alert("DECRYPTED", f"{filename} -> {out_name}")
        return jsonify({"status": "ok"})
    except Exception:
        log_alert("ALERT", f"Decryption failed for {filename} (tampered file or wrong key)")
        return jsonify({"error": "Decryption failed: file tampered or wrong key."}), 400


@app.route("/api/baseline", methods=["POST"])
def create_baseline():
    baseline = scan_directory()
    with lock:
        with open(BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=4)
    log_alert("BASELINE", f"Indexed {len(baseline)} files with SHA-256")
    return jsonify({"status": "ok"})


@app.route("/api/monitor/toggle", methods=["POST"])
def toggle_monitor():
    global monitor_running, monitor_thread
    if not monitor_running:
        if not os.path.exists(BASELINE_FILE):
            create_baseline()
        monitor_running = True
        monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
        monitor_thread.start()
        log_alert("MONITOR", "Real-time integrity monitoring started")
    else:
        monitor_running = False
        log_alert("MONITOR", "Real-time integrity monitoring stopped")
    return jsonify({"monitor_running": monitor_running})


@app.route("/api/upload", methods=["POST"])
def upload_file():
    f = request.files.get("file")
    if f and f.filename:
        safe_name = os.path.basename(f.filename)
        f.save(os.path.join(MONITOR_DIR, safe_name))
        log_alert("UPLOAD", f"{safe_name} added via web interface")
    return jsonify({"status": "ok"})


@app.route("/api/clear-logs", methods=["POST"])
def clear_logs():
    with lock:
        open(LOG_FILE, "w", encoding="utf-8").close()
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)