from Crypto.Cipher import AES
import base64

KEY = b'Sixteen byte key'

def encrypt_data(data):
    cipher = AES.new(KEY, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data.encode('utf-8'))
    return base64.b64encode(cipher.nonce + ciphertext).decode('utf-8')

def decrypt_data(encrypted_data):
    data = base64.b64decode(encrypted_data)
    nonce = data[:16]
    ciphertext = data[16:]
    cipher = AES.new(KEY, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt(ciphertext).decode('utf-8')
