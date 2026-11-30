from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

BASE_DIR = Path(__file__).resolve().parent.parent
PKI_DIR = BASE_DIR / "storage" / "pki"

ca_cert = x509.load_pem_x509_certificate(
    (PKI_DIR / "ca_certificate.pem").read_bytes()
)

user_cert = x509.load_pem_x509_certificate(
    (PKI_DIR / "secureshare_certificate.pem").read_bytes()
)

now = datetime.now(timezone.utc)

try:
    # Verifier la periode de validite
    for cert in (ca_cert, user_cert):
        if not (
            cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        ):
            raise ValueError("Certificat expire ou non valide.")

    # Verifier que le certificat est emis par notre CA
    if user_cert.issuer != ca_cert.subject:
        raise ValueError("Emetteur incorrect.")

    # Verifier que la CA est bien une autorite
    constraints = ca_cert.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    if not constraints.ca:
        raise ValueError("Certificat CA invalide.")

    # Verifier la signature du certificat de la CA
    ca_cert.public_key().verify(
        ca_cert.signature,
        ca_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        ca_cert.signature_hash_algorithm
    )

    # Verifier la signature du certificat SecureShare
    ca_cert.public_key().verify(
        user_cert.signature,
        user_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        user_cert.signature_hash_algorithm
    )

    print("Certificats X.509 verifies avec succes !")
    print("CA locale valide.")
    print("Certificat SecureShare valide.")

except Exception as error:
    print("Verification echouee :", error)
    raise SystemExit(1)