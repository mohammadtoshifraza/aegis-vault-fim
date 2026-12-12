import os
import json
import time
import hashlib
import secrets
from datetime import datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "vault.key"
BASELINE_FILE = "baseline.json"
LOG_FILE = "fim_alerts.log"

def log_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(entry + "\n")

def generate_key():
    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    print(f"AES-256 key saved to {KEY_FILE}.")

def load_key():
    if not os.path.exists(KEY_FILE):
        print("Key file not found. Generate a key first.")
        return None
    with open(KEY_FILE, "rb") as f:
        return f.read()

def encrypt_file(filepath):
    key = load_key()
    if not key or not os.path.exists(filepath):
        print("Invalid key or file path.")
        return
    with open(filepath, "rb") as f:
        data = f.read()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    out_path = filepath + ".enc"
    with open(out_path, "wb") as f:
        f.write(nonce + ciphertext)
    log_alert(f"ENCRYPTED: {filepath} -> {out_path}")

def decrypt_file(filepath):
    key = load_key()
    if not key or not os.path.exists(filepath):
        print("Invalid key or file path.")
        return
    with open(filepath, "rb") as f:
        raw = f.read()
    nonce, ciphertext = raw[:12], raw[12:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        out_path = filepath.replace(".enc", ".dec")
        with open(out_path, "wb") as f:
            f.write(plaintext)
        log_alert(f"DECRYPTED: {filepath} -> {out_path}")
    except Exception:
        log_alert(f"ALERT: Decryption failed for {filepath}. Wrong key or file tampered.")

def sha256_hash(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def scan_directory(folder):
    hashes = {}
    for root, _, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            hashes[path] = sha256_hash(path)
    return hashes

def create_baseline(folder):
    if not os.path.isdir(folder):
        print("Folder does not exist.")
        return
    baseline = scan_directory(folder)
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=4)
    log_alert(f"BASELINE CREATED: {len(baseline)} files indexed in '{folder}'.")

def monitor_folder(folder):
    if not os.path.exists(BASELINE_FILE):
        print("Baseline not found. Create a baseline first.")
        return
    with open(BASELINE_FILE, "r", encoding="utf-8") as f:
        baseline = json.load(f)
    print(f"Monitoring '{folder}'... Press Ctrl+C to stop.")
    try:
        while True:
            current = scan_directory(folder)
            for path, current_hash in current.items():
                if path not in baseline:
                    log_alert(f"ALERT [NEW FILE]: {path}")
                    baseline[path] = current_hash
                elif baseline[path] != current_hash:
                    log_alert(f"ALERT [MODIFIED]: {path} (SHA-256 mismatch)")
                    baseline[path] = current_hash
            for path in list(baseline.keys()):
                if path not in current:
                    log_alert(f"ALERT [DELETED]: {path}")
                    del baseline[path]
            time.sleep(2)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")

def clean_path(prompt):
    return input(prompt).strip().strip('"').strip("'")

def main():
    while True:
        print("\n--- Vault & File Integrity Monitor ---")
        print("1. Generate AES-256 Key")
        print("2. Encrypt File")
        print("3. Decrypt File")
        print("4. Create Integrity Baseline")
        print("5. Start Real-Time Monitor")
        print("6. Exit")
        choice = input("Select option: ").strip()
        if choice == "1":
            generate_key()
        elif choice == "2":
            encrypt_file(clean_path("File path to encrypt: "))
        elif choice == "3":
            decrypt_file(clean_path("File path to decrypt (.enc): "))
        elif choice == "4":
            create_baseline(clean_path("Folder path to baseline: "))
        elif choice == "5":
            monitor_folder(clean_path("Folder path to monitor: "))
        elif choice == "6":
            break
        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()