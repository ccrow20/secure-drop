import network
import os
import ssl
import json
import threading
import socket
import hashlib
from cryptography.fernet import Fernet

SAVE_LOCATION = "received"
pending = {"event": threading.Event(), "answer": None, "waiting": False}

def recv_exact(tls, n):
    data = b""
    while len(data) < n:
        chunk = tls.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data

#sequence numbers added to payload and encrypted = token
#just uses session key again to encrypt/decrypt
def send_secure_msg(tls, user, email, payload):
    user["seq_nums"] += 1
    plaintext = user["seq_nums"].to_bytes(8) + payload
    token = Fernet(user["session_keys"][email]).encrypt(plaintext)
    tls.sendall(len(token).to_bytes(4))
    tls.sendall(token)

def recv_secure_msg(tls, user, email):
    length = int.from_bytes(recv_exact(tls, 4))
    token = recv_exact(tls, length)
    plaintext = Fernet(user["session_keys"][email]).decrypt(token)
    seq = int.from_bytes(plaintext[:8])
    if seq <= user["last_seq"].get(email, -1):
        raise ValueError("replayed message.")
    user["last_seq"][email] = seq
    return plaintext[8:]

def receive_file(tls, user, email):
    if email not in user["session_keys"]:
        return
    try:
        header = json.loads(recv_secure_msg(tls, user, email))
        name = os.path.basename(header["name"])

        pending["answer"] = None
        pending["event"].clear()
        pending["waiting"] = True
        print(f"\n{email} wants to send {name} ({header['size']} bytes). Accept(y/n)?", end="", flush=True)

        answered = pending["event"].wait(timeout=30)
        pending["waiting"] = False
        if not answered or pending["answer"] != "y":
            tls.sendall(b"DECLINE")
            return
        tls.sendall(b"ACCEPT")
        data = recv_secure_msg(tls, user, email)
        sent_hash = recv_secure_msg(tls, user, email)
        if hashlib.sha256(data).digest() != sent_hash or len(data) != header["size"]:
            tls.sendall(b"FAIL")
            print("\nTransfer failed. files did not match")
            return

        os.makedirs(SAVE_LOCATION, exist_ok=True)
        save_path = os.path.join(SAVE_LOCATION, name)

        with open(save_path, "wb") as f:
            f.write(data)
        tls.sendall(b"DONE")
        print(f"\nReceived {name} from {email}.")
    except (InvalidToken, ValueError, KeyError):
        print("Transfer rejected: data was tampered with")

def send_file(user, recipient, filepath):
    if recipient not in user["addresses"] or recipient not in user["session_keys"]:
        print("Unable to establish ip, please run list first.")
        return
    filepath = os.path.join(os.path.expanduser("~"), filepath)
    if not os.path.isfile(filepath):
        print("File not found.")
        return

    with open(filepath, "rb") as f:
        data = f.read()
    header = json.dumps({"name": os.path.basename(filepath), "size": len(data)}).encode()
    ip, port, = user["addresses"][recipient]
    try:
        with socket.create_connection((ip, port), timeout=3) as raw:
            with user["client_context"].wrap_socket(raw) as tls:
                if network.peer_email(tls) != recipient:
                    print("Wrong person answered request.")
                    return
                tls.settimeout(40)
                tls.sendall(b"FILE")
                send_secure_msg(tls, user, recipient, header)
                print("Waiting for contact to accept.")
                if tls.recv(8) != b"ACCEPT":
                    print("Contact declined transfer.")
                    return
                print("Contact accepted tranfer.")
                send_secure_msg(tls, user, recipient, data)
                send_secure_msg(tls, user, recipient, hashlib.sha256(data).digest())
                if tls.recv(8) == b"DONE":
                    print("Transfer successful.")
                else:
                    print("Transfer Failed.")
    except (ssl.SSLError, OSError):
        print("Failed to send file. Maybe contact is offline.")