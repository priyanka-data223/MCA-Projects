import os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def decrypt_slice(enc_path, key):
    if not os.path.exists(enc_path):
        print(f"File not found: {enc_path}, skipping decryption.")
        return None
    with open(enc_path, "rb") as f:
        nonce_ct = f.read()
    nonce = nonce_ct[:12]   # first 12 bytes = nonce
    ct = nonce_ct[12:]      # rest = ciphertext+tag
    chacha = ChaCha20Poly1305(key)
    try:
        plaintext = chacha.decrypt(nonce, ct, None)
    except Exception as e:
        print(f"Decryption failed for {enc_path}: {e}")
        return None
    dec_path = enc_path.replace("enc_slice", "dec_slice")
    with open(dec_path, "wb") as df:
        df.write(plaintext)
    print(f"Decrypted {enc_path} -> {dec_path}")
    return dec_path

def decrypt_all_slices_from_folders(folders, key):
    decrypted_files = []
    all_files = []
    for folder in folders:
        folder_path = os.path.abspath(folder)
        if not os.path.exists(folder_path):
            print(f"Folder {folder} does not exist, skipping.")
            continue
        enc_slices = [os.path.join(folder_path, f) for f in os.listdir(folder_path) if f.startswith("enc_slice_")]
        all_files.extend(enc_slices)
    all_files.sort()  # Ensure order by filename
    for enc_file in all_files:
        dec_file = decrypt_slice(enc_file, key)
        if dec_file:
            decrypted_files.append(dec_file)
    return decrypted_files

def reconstruct_file(decrypted_slices):
    # Read original filename from file saved during encryption
    if not os.path.exists("original_name.txt"):
        print("Original filename not found. Saving as reconstructed_file.bin")
        output_file = "reconstructed_file.bin"
    else:
        with open("original_name.txt", "r") as f:
            original_name = f.read().strip()
        output_file = f"reconstructed_{original_name}"

    with open(output_file, "wb") as outfile:
        for dec_file in decrypted_slices:
            with open(dec_file, "rb") as infile:
                outfile.write(infile.read())
    print(f"File reconstructed as '{output_file}'")

if __name__ == "__main__":
    key_hex = input("Enter encryption key (hex): ").strip().replace(" ", "")
    key = bytes.fromhex(key_hex)

    slice_folders = ["clode a", "clode b"]

    decrypted_slices = decrypt_all_slices_from_folders(slice_folders, key)
    if decrypted_slices:
        reconstruct_file(decrypted_slices)
    else:
        print("No slices decrypted, so reconstruction skipped.")
