# PBA 2: AES File Encryption Locker

A web app (Flask) that protects hospital patient files with **AES-256** encryption.
Pick any file (PDF, image, document), enter a password, and the app turns it into an
encrypted `.locked` file. The same password unlocks it. The app also has an
**ECB vs CBC** comparison that encrypts an image both ways and shows the results side by side.

**Language and tools:** Python 3, Flask, HTML/CSS/JavaScript, PyCryptodome, Pillow

## Features
| Page tab | What it does |
|---|---|
| **Lock File** | Encrypts any file with AES-256-GCM. The key comes from the password using PBKDF2-HMAC-SHA256 (200,000 iterations, random 16-byte salt). The output is `<file>.locked`. |
| **Unlock File** | Decrypts a `.locked` file and restores the original file name. A wrong password or a modified file is detected by the GCM authentication tag. |
| **ECB vs CBC** | Encrypts an image's pixels with AES-ECB and AES-CBC using the same key. ECB still shows the picture's outline; CBC looks like random noise. |

## How it works
```
LOCK:   password + random salt --PBKDF2-SHA256--> 256-bit key
        key + random nonce --AES-256-GCM--> ciphertext + tag
        file = MAGIC | salt | nonce | tag | ciphertext(name + data)

UNLOCK: read salt/nonce/tag -> re-derive key from password
        AES-GCM decrypt_and_verify -> tag OK? restore file : "wrong password"
```

## Run it
```bash
pip install -r requirements.txt
python app.py
```
Then open **http://127.0.0.1:5000** in your browser. Files are processed in memory only; nothing is saved on the server.

Run the tests:
```bash
python -m unittest discover tests -v
```

## Project files
```
app.py                 Flask server + API (/api/lock, /api/unlock, /api/compare)
templates/index.html   The website
static/style.css       Styling
static/app.js          Front-end logic (uploads, results, password meter)
crypto_core.py         All the cryptography (key derivation, lock, unlock, ECB/CBC)
tests/                 Unit tests (8 tests)
sample_files/          Sample patient record (fictional) + logo image for the ECB demo
requirements.txt       pycryptodome, pillow
```

## Demo steps (for the video)
1. **Lock:** drop `sample_files/patient_record.txt` into the Lock tab, type a password twice, then click **Lock file**. Download `patient_record.txt.locked` and open it in Notepad to show it is unreadable.
2. **Unlock with a wrong password:** in the Unlock tab you get an error, because the GCM tag check fails.
3. **Unlock with the right password:** the original file comes back.
4. **ECB vs CBC:** click **Encrypt both ways**. The red cross is still visible in the ECB image but not in the CBC image.
