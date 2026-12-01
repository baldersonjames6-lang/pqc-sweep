import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def encrypt_pii(data_string):
    # This is the cryptographic sink our engine needs to find
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # RSA-OAEP encrypt the value and store it as base64 text
    ciphertext = public_key.encrypt(
        data_string.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return base64.b64encode(ciphertext).decode()


def decrypt_pii(token, private_key):
    # Downstream readers decrypt with the RSA private key
    plaintext = private_key.decrypt(
        base64.b64decode(token),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return plaintext.decode()
