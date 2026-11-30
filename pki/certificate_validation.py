from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

BASE_DIR = Path(__file__).resolve().parent.parent

CA_CERT_PATH = (
    BASE_DIR / "storage" / "pki" / "ca_certificate.pem"
)


def verify_local_certificate(cert):
    ca_cert = x509.load_pem_x509_certificate(
        CA_CERT_PATH.read_bytes()
    )

    now = datetime.now(timezone.utc)

    # Verifier les dates
    for certificate in (ca_cert, cert):
        if not (
            certificate.not_valid_before_utc
            <= now
            <= certificate.not_valid_after_utc
        ):
            raise ValueError("Certificat expire ou non valide.")

    # Verifier la relation entre la CA et le certificat
    if ca_cert.subject != ca_cert.issuer:
        raise ValueError("CA locale incorrecte.")

    if cert.issuer != ca_cert.subject:
        raise ValueError("Emetteur du certificat incorrect.")

    try:
        ca_constraints = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value

        cert_constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value

        ca_usage = ca_cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value

        cert_usage = cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value

    except x509.ExtensionNotFound as error:
        raise ValueError("Extension X.509 manquante.") from error

    if not ca_constraints.ca or not ca_usage.key_cert_sign:
        raise ValueError("Autorite de certification invalide.")

    if cert_constraints.ca or not cert_usage.digital_signature:
        raise ValueError("Usage du certificat incorrect.")

    # Verifier la signature de la CA
    ca_cert.public_key().verify(
        ca_cert.signature,
        ca_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        ca_cert.signature_hash_algorithm
    )

    # Verifier la signature du certificat SecureShare
    ca_cert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm
    )

    return True
