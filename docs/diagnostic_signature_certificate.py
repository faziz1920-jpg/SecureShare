from pathlib import Path
import hmac
import sys

# Ajouter le dossier principal SecureShare
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

from database import get_connection
from security.crypto import decrypt_file, calculate_sha256


# Recuperer le dernier fichier signe
conn = get_connection()

file = conn.execute("""
    SELECT original_name, stored_name, nonce, sha256, signature
    FROM files
    WHERE signature IS NOT NULL
    ORDER BY id DESC
    LIMIT 1
""").fetchone()

conn.close()

if file is None:
    raise SystemExit("Aucun fichier signe trouve.")

# Dechiffrer le fichier
encrypted_data = (
    BASE_DIR / "storage" / file["stored_name"]
).read_bytes()

data = decrypt_file(encrypted_data, file["nonce"])

# Verifier SHA-256
if not hmac.compare_digest(
    calculate_sha256(data), file["sha256"]
):
    raise SystemExit("Erreur integrite SHA-256.")

# Charger le certificat X.509
cert_path = (
    BASE_DIR / "storage" / "pki"
    / "secureshare_certificate.pem"
)

cert = x509.load_pem_x509_certificate(
    cert_path.read_bytes()
)

# Verifier la signature RSA-PSS
try:
    cert.public_key().verify(
        file["signature"],
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    print("Fichier :", file["original_name"])
    print("SHA-256 : valide")
    print("Signature RSA-PSS : valide")
    print("Verification avec certificat X.509 : reussie")

except InvalidSignature:
    print("Signature RSA-PSS invalide !")
    raise SystemExit(1)
