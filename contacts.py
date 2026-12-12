from cryptography.fernet import Fernet, InvalidToken

import json
import os
import socket
import ssl
import network

CONTACTS_FILE = "contacts.enc"

def load_contacts(key):
    if not os.path.exists(CONTACTS_FILE):
        return {}
    with open(CONTACTS_FILE, "rb") as file:
        token = file.read()
    try:
        return json.loads(Fernet(key).decrypt(token))
    except InvalidToken:
        print("Contacts list was tampered with or can't be decrypted")
        return None

def save_contacts(contacts, key):
    token = Fernet(key).encrypt(json.dumps(contacts).encode())
    with open(CONTACTS_FILE, "wb") as file:
        file.write(token)

def add_contact(key):
    contacts = load_contacts(key)
    if contacts is None:
        return
    name = input("Enter Full Name: ")
    email = input("Enter Email Address: ")
    contacts[email] = name
    save_contacts(contacts, key)
    print("Contact Added.")

def list_online(user):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        udp.settimeout(2)
        udp.sendto(b"SecureDropBroadcast", ("<broadcast>", 9999))
        peers = []
        try:
            while True:
                data, (ip, _) = udp.recvfrom(1024)
                peers.append((ip, json.loads(data)["tcp_port"]))
        except socket.timeout:
            pass
    
    my_contacts = load_contacts(user["contacts_key"]) or {}
    print("The following contacts are online:")
    for ip, port, in peers:
        try:
            with socket.create_connection((ip, port), timeout=3) as raw:
                with user["client_context"].wrap_socket(raw) as tls:
                    email = network.peer_email(tls)
                    if email == user["email"] or email not in my_contacts:
                        continue
                    key = Fernet.generate_key()
                    tls.sendall(b"LIST")
                    tls.sendall(key)
                    if tls.recv(16) == b"yo":
                        user["session_keys"][email] = key
                        user["last_seq"].pop(email, None)
                        user["addresses"][email] = (ip, port)
                        print(f"* {my_contacts[email]} <{email}>")
        except (ssl.SSLError, OSError):
            continue