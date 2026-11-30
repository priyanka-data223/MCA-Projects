# MCA-Projects
# Secure Multi-Cloud Storage with Encrypted Data Fragmentation

## Project Overview
This project provides a secure file storage system using encrypted data fragmentation. Files are divided into smaller slices, encrypted using ChaCha20-Poly1305, and distributed across multiple cloud storage folders.

## Technologies Used
- Python
- Flask
- Cryptography
- ChaCha20-Poly1305
- HTML and CSS

## Key Features
- File upload
- File slicing and fragmentation
- Secure encryption and decryption
- Distribution of encrypted slices
- File reconstruction after decryption
- Password hashing using PBKDF2

## Project Files
- `app.py` – Main Flask application
- `crypter.py` – Encryption functionality
- `decrypt.py` – Decryption functionality
- `dsdu.py` – File slicing functionality

## Installation
Install the required packages:

```bash
pip install Flask cryptography
```

## Note
This is an academic MCA project developed for secure multi-cloud file storage and encryption.
