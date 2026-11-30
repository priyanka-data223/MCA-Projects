import os
import re
import json
import shutil
import secrets
import hashlib
from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ---------------------------
# Configuration & folders
# ---------------------------
app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
CLODE_A = "clode_a"
CLODE_B = "clode_b"
CLOUD_A = "cloud_a"   # decrypted outputs from clode_a
CLOUD_B = "cloud_b"   # decrypted outputs from clode_b

for d in [UPLOAD_FOLDER, CLODE_A, CLODE_B, CLOUD_A, CLOUD_B]:
    os.makedirs(d, exist_ok=True)

# ---------------------------
# Password hashing helpers (PBKDF2)
# ---------------------------
def hash_password(password: str) -> str:
    """Return salt:dk hex string."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex() + ":" + dk.hex()

def verify_password(stored: str, provided: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        test = hashlib.pbkdf2_hmac("sha256", provided.encode("utf-8"), salt, 200_000)
        return secrets.compare_digest(test, expected)
    except Exception:
        return False

# ---------------------------
# File slicing (streaming)
# ---------------------------
def slice_file_stream(path, parts):
    """Slice file at path into `parts` files named slice_1.bin ... slice_n.bin"""
    file_size = os.path.getsize(path)
    if parts <= 0:
        parts = 1
    part_size = file_size // parts
    slices = []
    with open(path, "rb") as src:
        for i in range(parts):
            # compute size for this slice (last slice may be larger)
            size_this = part_size if i < parts - 1 else (file_size - part_size * (parts - 1))
            slice_name = f"slice_{i+1}.bin"
            with open(slice_name, "wb") as out:
                to_write = size_this
                while to_write > 0:
                    chunk = src.read(min(65536, to_write))
                    if not chunk:
                        break
                    out.write(chunk)
                    to_write -= len(chunk)
            slices.append(slice_name)
    return slices

# ---------------------------
# Encryption helpers (ChaCha20-Poly1305)
# ---------------------------
def encrypt_slice(path, key_bytes):
    with open(path, "rb") as f:
        data = f.read()
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(key_bytes)
    ct = aead.encrypt(nonce, data, None)
    out = path.replace("slice_", "enc_slice_")
    with open(out, "wb") as of:
        of.write(nonce + ct)
    return out

# ---------------------------
# Distribute to cloud folders
# ---------------------------
def distribute_encrypted_slices(enc_files):
    for i, src in enumerate(enc_files):
        target_folder = CLODE_A if i % 2 == 0 else CLODE_B
        dst = os.path.join(target_folder, os.path.basename(src))
        shutil.move(src, dst)

# ---------------------------
# Collect encrypted slices (sorted by index)
# ---------------------------
def collect_encrypted_slices(folders):
    """Return list of full paths to enc_slice_<n>.bin sorted by n across given folders."""
    pattern = re.compile(r"enc_slice_(\d+)\.bin$")
    found = []
    for folder in folders:
        if not os.path.exists(folder):
            continue
        for name in os.listdir(folder):
            m = pattern.match(name)
            if m:
                idx = int(m.group(1))
                found.append((idx, os.path.join(folder, name)))
    found.sort(key=lambda x: x[0])
    return [p for idx, p in found]

# ---------------------------
# Decrypt a single encrypted slice
# ---------------------------
def decrypt_slice(enc_path, key_bytes, out_folder):
    with open(enc_path, "rb") as f:
        blob = f.read()
    nonce = blob[:12]
    ct = blob[12:]
    aead = ChaCha20Poly1305(key_bytes)
    pt = aead.decrypt(nonce, ct, None)
    os.makedirs(out_folder, exist_ok=True)
    out_name = os.path.join(out_folder, os.path.basename(enc_path).replace("enc_slice_", "dec_slice_"))
    with open(out_name, "wb") as of:
        of.write(pt)
    return out_name

# ---------------------------
# Reconstruct into output_path (preserve extension)
# ---------------------------
def reconstruct_file(decrypted_files, output_path):
    out_dir = os.path.dirname(output_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(output_path, "wb") as out:
        for fpath in decrypted_files:
            with open(fpath, "rb") as inf:
                shutil.copyfileobj(inf, out)
    return output_path

# ---------------------------
# Routes
# ---------------------------
@app.route("/")
def index():
    # index.html should have the upload form for file, slices, pkey and optionally algo (if you add)
    return render_template("index.html")

@app.route("/encrypt", methods=["POST"])
def encrypt():
    file = request.files.get("file")
    if not file:
        return "No file uploaded", 400

    slices = int(request.form.get("slices", 2))
    private_key = request.form.get("pkey", "").strip()

    # save uploaded file with secure filename
    orig_filename = secure_filename(file.filename)
    if orig_filename == "":
        return "Invalid filename", 400
    upload_path = os.path.join(UPLOAD_FOLDER, orig_filename)
    file.save(upload_path)

    # create upload_id and metadata
    upload_id = secrets.token_hex(8)
    meta = {
        "upload_id": upload_id,
        "original_name": orig_filename,
        "slices": slices
    }
    meta_path = os.path.join(UPLOAD_FOLDER, f"{upload_id}.meta.json")
    with open(meta_path, "w") as mf:
        json.dump(meta, mf)

    # store hashed private key (single-user approach). For multi-user, store per-user with upload_id
    hashed = hash_password(private_key)
    with open("private_key.txt", "w") as pkf:
        pkf.write(hashed)

    # generate ChaCha key and convert to hex for the user
    key = ChaCha20Poly1305.generate_key()
    key_hex = key.hex()

    # slice and encrypt
    slice_files = slice_file_stream(upload_path, slices)
    enc_files = []
    for s in slice_files:
        enc = encrypt_slice(s, key)
        enc_files.append(enc)

    # distribute encrypted slices to cloud folders
    distribute_encrypted_slices(enc_files)

    # render success page — ensure your template shows both key_hex and upload_id
    return render_template("encrypt_done.html", key_hex=key_hex, upload_id=upload_id)

@app.route("/decrypt", methods=["POST"])
def decrypt():
    key_hex = request.form.get("hexkey", "").strip().replace(" ", "")
    provided_private = request.form.get("pkey", "").strip()
    upload_id = request.form.get("upload_id", "").strip()  # optional: recommended

    # verify private key exists and matches
    if not os.path.exists("private_key.txt"):
        return "Private key not set on server!", 400
    stored = open("private_key.txt").read().strip()
    if not verify_password(stored, provided_private):
        return "❌ Wrong Private Key!", 400

    # determine metadata file: use provided upload_id else pick latest
    meta_path = None
    if upload_id:
        candidate = os.path.join(UPLOAD_FOLDER, f"{upload_id}.meta.json")
        if os.path.exists(candidate):
            meta_path = candidate
        else:
            return "Metadata for provided Upload ID not found.", 400
    else:
        # fallback: pick most recent metadata file in uploads
        metas = [os.path.join(UPLOAD_FOLDER, p) for p in os.listdir(UPLOAD_FOLDER) if p.endswith(".meta.json")]
        if not metas:
            return "No metadata found. Please provide upload_id.", 400
        metas.sort(key=os.path.getmtime)
        meta_path = metas[-1]

    with open(meta_path, "r") as mf:
        meta = json.load(mf)
    original_name = meta.get("original_name", "reconstructed.bin")

    # parse key
    try:
        key = bytes.fromhex(key_hex)
    except Exception:
        return "Invalid hex key format", 400

    # collect encrypted slices
    enc_files = collect_encrypted_slices([CLODE_A, CLODE_B])
    if not enc_files:
        return "No encrypted slices found in cloud folders", 400

    # decrypt into cloud_a/cloud_b preserving order parity
    dec_files = []
    for enc in enc_files:
        src_folder = os.path.basename(os.path.dirname(enc))
        out_folder = CLOUD_A if src_folder == os.path.basename(CLODE_A) else CLOUD_B
        try:
            dec = decrypt_slice(enc, key, out_folder)
            dec_files.append(dec)
        except Exception as e:
            return f"Decryption failed for {os.path.basename(enc)}: {str(e)}", 400

    # sort decrypted files by index
    pattern = re.compile(r"dec_slice_(\d+)\.bin$")
    dec_files_sorted = sorted(dec_files, key=lambda p: int(pattern.search(os.path.basename(p)).group(1)))

    # reconstruct file using original filename (safe)
    recon_basename = secure_filename(original_name)
    recon_filename = f"reconstructed_{secrets.token_hex(6)}_{recon_basename}"
    recon_path = os.path.join(UPLOAD_FOLDER, recon_filename)
    reconstruct_file(dec_files_sorted, recon_path)

    # send file as attachment with original filename
    try:
        return send_file(recon_path, as_attachment=True, download_name=original_name)
    except TypeError:
        return send_file(recon_path, as_attachment=True, attachment_filename=original_name)

# ---------------------------
# Start server
# ---------------------------
if __name__ == "__main__":
    print("\n✅ Server running at: http://127.0.0.1:5000\n")
    app.run(debug=True)
