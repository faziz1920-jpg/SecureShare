from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE_DIR = Path(__file__).resolve().parent.parent
PKI_DIR = BASE_DIR / "storage" / "pki"
KEY_DIR = BASE_DIR / "storage" / "keys"

PKI_DIR.mkdir(parents=True, exist_ok=True)

ca_key_path = PKI_DIR / "ca_private.key"
ca_cert_path = PKI_DIR / "ca_certificate.pem"
user_cert_path = PKI_DIR / "secureshare_certificate.pem"
user_public_key_path = KEY_DIR / "public_key.pem"

if any(p.exists() for p in (
    ca_key_path, ca_cert_path, user_cert_path
)):
    raise SystemExit(
        "Certificats deja presents. Ne pas les ecraser."
    )

# 1. Creer la cle privee de la CA
ca_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=3072
)

ca_name = x509.Name([
    x509.NameAttribute(
        NameOID.COMMON_NAME,
        "SecureShare Local CA"
    )
])

now = datetime.now(timezone.utc)

# 2. Creer certificat autosigne de la CA
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=365))
    .add_extension(
        x509.BasicConstraints(ca=True, path_length=0),
        critical=True
    )
    .add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True
    )
    .sign(ca_key, hashes.SHA256())
)

# 3. Charger cle publique de signature SecureShare
user_public_key = serialization.load_pem_public_key(
    user_public_key_path.read_bytes()
)

user_name = x509.Name([
    x509.NameAttribute(
        NameOID.COMMON_NAME,
        "SecureShare Demo Signer"
    )
])

# 4. Creer certificat signe par notre CA
user_cert = (
    x509.CertificateBuilder()
    .subject_name(user_name)
    .issuer_name(ca_name)
    .public_key(user_public_key)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=180))
    .add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    )
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=True,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True
    )
    .sign(ca_key, hashes.SHA256())
)

# 5. Sauvegarder
with open(ca_key_path, "xb") as f:
    f.write(ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    ))

with open(ca_cert_path, "xb") as f:
    f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

with open(user_cert_path, "xb") as f:
    f.write(user_cert.public_bytes(serialization.Encoding.PEM))

print("CA locale et certificats X.509 crees avec succes !")
