#!/usr/bin/env python3
"""
encrypt_only.py
Encryption-only CLI for multi-cloud slice storage using ChaCha20-Poly1305.

- Produces enc_slice_N.bin files and moves them to cloud_a/ and cloud_b/
- Saves metadata: uploads/meta_<upload_id>.json
- Saves key: uploads/key_<upload_id>.txt
"""
import os
import json
import shutil
import secrets
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# --- Configuration ---
UPLOADS = "uploads"
CLOUD_A = "cloud_a"
CLOUD_B = "cloud_b"
SLICE_PREFIX = "slice_"
ENC_PREFIX = "enc_slice_"

# ensure folders exist
for d in [UPLOADS, CLOUD_A, CLOUD_B]:
    os.makedirs(d, exist_ok=True)

# --- Helpers ---
def slice_file_stream(input_path, parts):
    file_size = os.path.getsize(input_path)
    if parts <= 0:
        parts = 1
    part_size = file_size // parts
    slices = []
    with open(input_path, "rb") as src:
        for i in range(parts):
            size_this = part_size if i < parts - 1 else (file_size - part_size * (parts - 1))
            slice_name = f"{SLICE_PREFIX}{i+1}.bin"
            with open(slice_name, "wb") as out:
                to_write = size_this
                while to_write > 0:
                    chunk = src.read(min(65536, to_write))
                    if not chunk:
                        break
                    out.write(chunk)
                    to_write -= len(chunk)
            slices.append(slice_name)
            print(f"[slice] created: {slice_name} ({os.path.getsize(slice_name)} bytes)")
    return slices

def encrypt_slice_chacha(slice_path, key_bytes):
    if not os.path.exists(slice_path):
        print(f"[encrypt] slice not found: {slice_path}")
        return None
    with open(slice_path, "rb") as f:
        plaintext = f.read()
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(key_bytes)
    ct = aead.encrypt(nonce, plaintext, None)
    enc_name = os.path.basename(slice_path).replace(SLICE_PREFIX, ENC_PREFIX)
    with open(enc_name, "wb") as ef:
        ef.write(nonce + ct)
    print(f"[encrypt] {slice_path} -> {enc_name}")
    return enc_name

def distribute_encrypted_files(enc_files):
    for i, fname in enumerate(enc_files):
        target = CLOUD_A if i % 2 == 0 else CLOUD_B
        dest = os.path.join(target, fname)
        shutil.move(fname, dest)
        print(f"[distribute] moved {fname} -> {target}")

# --- Main encryption flow ---
def main():
    print("=== Encrypt Only: Multi-Cloud Slice Encrypt ===")
    src = input("Source file path (or name if in current dir): ").strip()
    if src == "":
        print("No file provided. Exiting.")
        return
    if not os.path.exists(src):
        print("Source file not found:", src)
        return

    try:
        parts = int(input("Number of slices (e.g. 4): ").strip() or "4")
    except ValueError:
        parts = 4

    # upload id
    upload_id = secrets.token_hex(8)

    # save metadata
    meta = {"upload_id": upload_id, "original_name": os.path.basename(src), "slices": parts}
    meta_path = os.path.join(UPLOADS, f"meta_{upload_id}.json")
    with open(meta_path, "w") as mf:
        json.dump(meta, mf)
    print(f"[meta] saved -> {meta_path}")

    # generate ChaCha20 key and save hex
    key = ChaCha20Poly1305.generate_key()
    key_hex = key.hex()
    key_file = os.path.join(UPLOADS, f"key_{upload_id}.txt")
    with open(key_file, "w") as kf:
        kf.write(key_hex)
    print(f"[key] generated and saved -> {key_file}")
    print("IMPORTANT: Keep the key and upload_id safe. You will need them for decryption.")

    # slice file
    slice_files = slice_file_stream(src, parts)

    # encrypt slices
    enc_files = []
    for s in slice_files:
        enc = encrypt_slice_chacha(s, key)
        if enc:
            enc_files.append(enc)

    # distribute encrypted files to clouds
    distribute_encrypted_files(enc_files)

    print("\n=== Encryption complete ===")
    print("Upload ID:", upload_id)
    print("Key file:", key_file)
    print("Meta file:", meta_path)
    print("Encrypted slices placed in:", CLOUD_A, "and", CLOUD_B)

if __name__ == "__main__":
    main()
