from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

import datetime
import json
import getpass
import os
import hashlib
import base64
import ssl
import network
import secrets

CA_PASSPHRASE = b"phrase"

def hash_password(password, password_salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), password_salt, 600_000).hex()
    #return hashlib.sha256(password_salt + password.encode()).hexdigest()

def make_contacts_key(password, contacts_salt):
    raw = hashlib.pbkdf2_hmac("sha256", password.encode(), contacts_salt, 600_000)
    return base64.urlsafe_b64encode(raw)

def read_password(prompt):
    try:
        return getpass.getpass(prompt, echo_char="*")
    except TypeError:
        return getpass.getpass(prompt)

def has_account():
    try:
        with open("passwd.json", "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("name", "") != ""
    except (FileNotFoundError, json.JSONDecodeError):
        return False

def register_user():
    name = input("Enter Full Name: ")
    email = input("Enter Email Address: ")
    while True:
        password = read_password("Enter Password: ")
        password2 = read_password("Enter Password: ")
        if password == password2:
            break
        print("Passwords did not match try again")

    password_salt = os.urandom(16)
    contacts_salt = os.urandom(16)

    data = {"name": name, 
            "email": email, 
            "password_salt": password_salt.hex(),
            "password": hash_password(password, password_salt),
            "contacts_salt": contacts_salt.hex()}

    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_key = private_key.public_key()

    with open("user.key", "wb") as file:
        file.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()),
        ))
    os.chmod("user.key", 0o600)

    with open("CA/ca.key", "rb") as file:
        ca_key = serialization.load_pem_private_key(file.read(), password=CA_PASSPHRASE)
    with open("CA/ca.crt", "rb") as file:
        ca_cert = x509.load_pem_x509_certificate(file.read())

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(
            x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, name),
                x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
            ]))
            .issuer_name(ca_cert.subject)
            .public_key(pub_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
    )

    with open("user.crt", "wb") as file:
        file.write(cert.public_bytes(serialization.Encoding.PEM))

    with open("passwd.json", "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)
    

def login_user():
    with open("passwd.json", "r", encoding="utf-8") as file:
        data = json.load(file)
    email = input("Enter Email Address: ")
    password = read_password("Enter Password: ")
    password_salt = bytes.fromhex(data["password_salt"])
    if email == data["email"] and hash_password(password, password_salt) == data["password"]:
        print("Welcome to SecureDrop\n"
        'Type "help" for commands')
        server_context, client_context = network.load_ssl_context(password)
        contacts_salt = bytes.fromhex(data["contacts_salt"])
        return {"name": data["name"],
                "email": data["email"],
                "contacts_key": make_contacts_key(password, contacts_salt),
                "server_context": server_context,
                "client_context": client_context,
                "session_keys": {},
                "addresses": {},
                "seq_nums": secrets.randbits(32),
                "last_seq": {}}
    print("Email and Password Combination Invalid.")
    return None