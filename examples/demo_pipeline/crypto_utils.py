import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from pqc_envelope import QuantumSafeHybridEnvelope, load_mlkem_private_key, load_mlkem_public_key


def encrypt_pii(data_string):
    # This is the cryptographic sink our engine needs to find

    # RSA-OAEP encrypt the value and store it as base64 text
    ciphertext = QuantumSafeHybridEnvelope().encrypt_bytes(data_string.encode(), load_mlkem_public_key())
    return base64.b64encode(ciphertext).decode()


def decrypt_pii(token, private_key):
    # Downstream readers decrypt with the RSA private key
    plaintext = QuantumSafeHybridEnvelope().decrypt(base64.b64decode(token), {'mlkem': load_mlkem_private_key, 'rsa': private_key}, legacy_padding=padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return plaintext.decode()
