import os
import sqlite3
import time
from flask_wtf.csrf import CSRFProtect
from datetime import timedelta
from pathlib import Path
from uuid import uuid4
from flask import flash
from security.crypto import encrypt_file, calculate_sha256
import io
import hmac
from flask import send_file

from flask import (
    Flask, request, redirect, render_template_string,
    url_for, session
)
from werkzeug.security import (
    generate_password_hash, check_password_hash
)
from database import get_connection, init_db
from cryptography.exceptions import InvalidTag
from security.crypto import decrypt_file
from security.signature import sign_data
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
from pki.certificate_validation import verify_local_certificate


app = Flask(__name__)
app.config["CSRF_ENABLED"] = True
STORAGE_DIR = Path(__file__).resolve().parent / "storage"
STORAGE_DIR.mkdir(exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

# Clé locale persistante pour les sessions Flask.
# Ne pas utiliser une clé fixe dans le code.
key_file = os.path.join(os.path.dirname(__file__), ".flask_secret")

if os.path.exists(key_file):
    with open(key_file, "rb") as f:
        app.secret_key = f.read()
else:
    app.secret_key = os.urandom(32)
    with open(key_file, "wb") as f:
        f.write(app.secret_key)


app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2)
)

csrf = CSRFProtect(app)

init_db()



@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return """
    <h1>Bienvenue sur SecureShare</h1>
    <p>Application Web de partage sécurisé de fichiers.</p>
    <a href="/register">Créer un compte</a>
    <br><br>
    <a href="/login">Se connecter</a>
    """


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or len(password) < 8:
            error = "Nom obligatoire et mot de passe de 8 caractères minimum."
        else:
            password_hash = generate_password_hash(password)

            try:
                with get_connection() as conn:
                    conn.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, password_hash)
                    )
                    conn.commit()

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                error = "Ce nom d'utilisateur existe déjà."

    return render_template_string("""
        <h1>Inscription SecureShare</h1>

        {% if error %}
            <p style="color:red">{{ error }}</p>
        {% endif %}

        <form method="POST">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Nom d'utilisateur :</label>
            <input type="text" name="username" required>

            <br><br>

            <label>Mot de passe :</label>
            <input type="password" name="password" minlength="8" required>

            <br><br>

            <button type="submit">Créer un compte</button>
        </form>

        <p><a href="/login">Déjà inscrit ? Connexion</a></p>
    """, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None


    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = int(time.time())

            attempt = conn.execute(
                "SELECT * FROM login_attempts WHERE username = ?",
                (username,)
            ).fetchone()

            if attempt and attempt["blocked_until"] > now:
                remaining = attempt["blocked_until"] - now
                error = f"Compte temporairement bloque. Reessayez dans {remaining} secondes."

            else:
                user = conn.execute(
                    "SELECT * FROM users WHERE username = ?",
                    (username,)
                ).fetchone()

                if user and check_password_hash(user["password_hash"], password):
                    conn.execute(
                        "DELETE FROM login_attempts WHERE username = ?",
                        (username,)
                    )

                    session.clear()
                    session.permanent = True
                    session["user_id"] = user["id"]
                    session["username"] = user["username"]

                    return redirect(url_for("dashboard"))

                failed = 0

                if attempt and attempt["blocked_until"] == 0:
                    failed = attempt["failed_attempts"]

                failed += 1
                blocked_until = 0

                if failed >= 5:
                    blocked_until = int(time.time()) + 60
                    error = "Trop de tentatives. Compte bloque pendant 60 secondes."
                else:
                    error = "Nom d'utilisateur ou mot de passe incorrect."

                conn.execute("""
                    INSERT INTO login_attempts
                    (username, failed_attempts, blocked_until)
                    VALUES (?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        failed_attempts = excluded.failed_attempts,
                        blocked_until = excluded.blocked_until
                """, (username, failed, blocked_until))


    return render_template_string("""
        <h1>Connexion SecureShare</h1>

        {% if error %}
            <p style="color:red">{{ error }}</p>
        {% endif %}

        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">

            <label>Nom d'utilisateur :</label>
            <input type="text" name="username" required>

            <br><br>

            <label>Mot de passe :</label>
            <input type="password" name="password" required>

            <br><br>

            <button type="submit">Se connecter</button>
        </form>

        <p><a href="/register">Créer un compte</a></p>
    """, error=error)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template_string("""
        <h1>Dashboard SecureShare</h1>
        <h2>Bienvenue {{ username }} !</h2>
        <p>Votre espace personnel est accessible.</p>
        <p><a href="{{ url_for('upload') }}">Déposer un fichier</a></p>
        <p><a href="{{ url_for('list_files') }}">Mes fichiers</a></p>

        <form action="/logout" method="POST">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">Déconnexion</button>
        </form>
    """, username=session["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("login"))

    error = None

    if request.method == "POST":
        file = request.files.get("file")

        if file is None or not file.filename:
            error = "Veuillez choisir un fichier."
        else:
            original_name = file.filename.replace("\\", "/").split("/")[-1]

            if not original_name or original_name in (".", ".."):
                error = "Nom de fichier invalide."
            else:
                data = file.read()
                sha256 = calculate_sha256(data)
                signature = sign_data(data)
                encrypted_data, nonce = encrypt_file(data)

                stored_name = uuid4().hex + ".enc"
                file_path = STORAGE_DIR / stored_name

                try:
                    with open(file_path, "xb") as f:
                        f.write(encrypted_data)

                    with get_connection() as conn:
                        conn.execute("""
                            INSERT INTO files
                            (owner_id, original_name, stored_name, sha256, nonce, signature)
                            VALUES (?, ?, ?, ?, ?, ?)
                        """, (
                            session["user_id"],
                            original_name,
                            stored_name,
                            sha256,
                            nonce,
                            signature
                        ))
                        conn.commit()

                    return redirect(url_for("dashboard"))

                except Exception:
                    file_path.unlink(missing_ok=True)
                    app.logger.exception("Echec du depot")
                    error = "Erreur pendant le depot du fichier."

    return render_template_string("""
        <h1>Upload SecureShare</h1>

        {% if error %}
            <p style="color:red">{{ error }}</p>
        {% endif %}

        <form method="POST" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Choisir un fichier :</label>
            <input type="file" name="file" required>

            <br><br>

            <button type="submit">Envoyer le fichier</button>
        </form>

        <p><a href="{{ url_for('dashboard') }}">Retour Dashboard</a></p>
    """, error=error)


@app.route("/files")
def list_files():
    if "user_id" not in session:
        return redirect(url_for("login"))

    with get_connection() as conn:
        files = conn.execute("""
            SELECT id, original_name, sha256, created_at
            FROM files
            WHERE owner_id = ?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

    return render_template_string("""
        <h1>Mes fichiers SecureShare</h1>

        {% if files %}
            <ul>
            {% for file in files %}
                <li>
                    {{ file["original_name"] }}
                    — {{ file["created_at"] }}
                    — <a href="{{ url_for('download_file', file_id=file['id']) }}">
                        Télécharger
                      </a>
                </li>
            {% endfor %}
            </ul>
        {% else %}
            <p>Aucun fichier déposé.</p>
        {% endif %}

        <p><a href="{{ url_for('upload') }}">Déposer un fichier</a></p>
        <p><a href="{{ url_for('dashboard') }}">Retour Dashboard</a></p>
    """, files=files)


@app.route("/download/<int:file_id>")
def download_file(file_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    with get_connection() as conn:
        file = conn.execute("""
            SELECT original_name, stored_name, sha256, nonce, signature
            FROM files
            WHERE id = ? AND owner_id = ?
        """, (file_id, session["user_id"])).fetchone()


    if file is None:
        return "Fichier introuvable ou accès refusé.", 404

    file_path = STORAGE_DIR / file["stored_name"]

    try:
        encrypted_data = file_path.read_bytes()
        decrypted_data = decrypt_file(encrypted_data, file["nonce"])

        actual_sha256 = calculate_sha256(decrypted_data)

        if not hmac.compare_digest(actual_sha256, file["sha256"]):
            return "Erreur : intégrité du fichier non vérifiée.", 400

        # Verifier la signature RSA-PSS

        # Verifier obligatoirement la signature RSA-PSS
        if not file["signature"]:
            return "Erreur : signature numerique absente.", 400

        cert_path = (
            STORAGE_DIR / "pki"
            / "secureshare_certificate.pem"
        )

        cert = x509.load_pem_x509_certificate(
            cert_path.read_bytes()
        )

        verify_local_certificate(cert)

        cert.public_key().verify(
            file["signature"],
            decrypted_data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )



        return send_file(
            io.BytesIO(decrypted_data),
            as_attachment=True,
            download_name=file["original_name"],
            mimetype="application/octet-stream"
        )

    except (FileNotFoundError, InvalidTag, InvalidSignature, ValueError):
            return "Erreur : fichier ou signature invalide.", 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
