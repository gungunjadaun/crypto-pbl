"""
app.py - Flask web app for the AES File Encryption Locker (PBA 2).

Pages / API:
  GET  /             -> the website (templates/index.html)
  POST /api/lock     -> upload a file + password, download the AES-256 encrypted .locked file
  POST /api/unlock   -> upload a .locked file + password, download the original file
  POST /api/compare  -> encrypt an image with AES-ECB and AES-CBC, return all three images
  GET  /samples/<f>  -> download the sample files used in the demo

Files are processed in memory only; nothing is saved on the server.

Run:  python app.py      then open  http://127.0.0.1:5000
"""

import base64
import io
import os
import time

from flask import Flask, jsonify, render_template, request, send_file, send_from_directory
from PIL import Image

import crypto_core as cc

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_DIR = os.path.join(HERE, "sample_files")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB upload limit


def error(message, status=400):
    return jsonify({"error": message}), status


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/samples/<path:name>")
def samples(name):
    return send_from_directory(SAMPLES_DIR, name, as_attachment=True)


# --------------------------------------------------------------------- LOCK
@app.post("/api/lock")
def api_lock():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    if not uploaded or uploaded.filename == "":
        return error("Please choose a file to lock.")
    if len(password) < 4:
        return error("Password must be at least 4 characters.")

    data = uploaded.read()
    start = time.perf_counter()
    blob = cc.encrypt_bytes(data, password, uploaded.filename)
    elapsed_ms = (time.perf_counter() - start) * 1000

    # split the header so the website can show what is inside the locked file
    p = len(cc.MAGIC)
    salt = blob[p:p + cc.SALT_SIZE]
    nonce = blob[p + cc.SALT_SIZE:p + cc.SALT_SIZE + cc.NONCE_SIZE]
    tag_start = p + cc.SALT_SIZE + cc.NONCE_SIZE
    tag = blob[tag_start:tag_start + cc.TAG_SIZE]
    ciphertext = blob[tag_start + cc.TAG_SIZE:]

    response = send_file(io.BytesIO(blob), as_attachment=True,
                         download_name=uploaded.filename + cc.LOCKED_EXT,
                         mimetype="application/octet-stream")
    response.headers.update({
        "X-Original-Size": str(len(data)),
        "X-Locked-Size": str(len(blob)),
        "X-Time-Ms": f"{elapsed_ms:.0f}",
        "X-Salt": salt.hex(),
        "X-Nonce": nonce.hex(),
        "X-Tag": tag.hex(),
        "X-Preview": ciphertext[:48].hex(),
    })
    return response


# ------------------------------------------------------------------- UNLOCK
@app.post("/api/unlock")
def api_unlock():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    if not uploaded or uploaded.filename == "":
        return error("Please choose a .locked file.")

    try:
        original_name, data = cc.decrypt_bytes(uploaded.read(), password)
    except cc.WrongPasswordError as e:
        return error(str(e), 403)
    except ValueError as e:
        return error(str(e))

    response = send_file(io.BytesIO(data), as_attachment=True,
                         download_name=original_name,
                         mimetype="application/octet-stream")
    response.headers["X-Original-Name"] = original_name
    response.headers["X-Original-Size"] = str(len(data))
    return response


# ------------------------------------------------------------- ECB vs CBC
def to_data_url(img):
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


@app.post("/api/compare")
def api_compare():
    uploaded = request.files.get("image")
    try:
        if uploaded and uploaded.filename:
            original = Image.open(uploaded.stream).convert("RGB")
        else:
            original = Image.open(os.path.join(SAMPLES_DIR, "hospital_logo.png")).convert("RGB")
    except Exception:
        return error("That file is not an image I can read.")

    original.thumbnail((480, 480))
    ecb, cbc = cc.encrypt_image_ecb_cbc(original)  # same random key for both modes

    # count how many 16-byte ciphertext blocks are repeated in each mode
    def repeated_blocks(img):
        raw = img.tobytes()
        blocks = [raw[i:i + 16] for i in range(0, len(raw) - 15, 16)]
        return len(blocks) - len(set(blocks)), len(blocks)

    ecb_rep, total = repeated_blocks(ecb)
    cbc_rep, _ = repeated_blocks(cbc)
    return jsonify({
        "original": to_data_url(original),
        "ecb": to_data_url(ecb),
        "cbc": to_data_url(cbc),
        "size": f"{original.width} x {original.height}",
        "total_blocks": total,
        "ecb_repeated": ecb_rep,
        "cbc_repeated": cbc_rep,
    })


@app.errorhandler(413)
def too_large(_):
    return error("File is too large (limit is 50 MB).", 413)


if __name__ == "__main__":
    print("\n  AES File Locker running at  http://127.0.0.1:5000\n")
    app.run(debug=False)
