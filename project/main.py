from flask import Flask, render_template, request, jsonify
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

app = Flask(__name__)

MASTER_PASSWORD = b"super-secret-password"


def derive_key(salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000
    )
    return kdf.derive(MASTER_PASSWORD)


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/encrypt', methods=['POST'])
def encrypt():
    text = request.json.get('text', '')

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = derive_key(salt)
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        text.encode(),
        None
    )

    token = base64.b64encode(
        salt + nonce + ciphertext
    ).decode()

    return jsonify({"result": token})


@app.route('/decrypt', methods=['POST'])
def decrypt():
    try:
        token = request.json.get('ciphertext', '')

        data = base64.b64decode(token)

        salt = data[:16]
        nonce = data[16:28]
        ciphertext = data[28:]

        key = derive_key(salt)
        aesgcm = AESGCM(key)

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            None
        ).decode()

        return jsonify({"result": plaintext})

    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == '__main__':
    app.run(debug=True)