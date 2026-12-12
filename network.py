import threading
import socket
import contacts
import ssl
import json
import transfer

from cryptography.fernet import Fernet

LISTEN_IP = '0.0.0.0'
UDP_PORT = 9999
TCP_PORT = 9998

def load_ssl_context(password):
    #server - accept connections
    server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="CA/ca.crt")
    server_context.verify_mode = ssl.CERT_REQUIRED

    #client
    client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile="CA/ca.crt")
    client_context.check_hostname = False

    for context in (server_context, client_context):
        context.load_cert_chain("user.crt", "user.key", password=password)
    return server_context, client_context

def peer_email(ssl_socket):
    for part in ssl_socket.getpeercert()["subject"]:
        for field, value in part:
            if field == "emailAddress":
                return value

def listen_for_broadcast(user):
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_socket.bind((LISTEN_IP, UDP_PORT))
    while True:
        data, addr = udp_socket.recvfrom(1024)
        if data == b"SecureDropBroadcast":
            udp_socket.sendto(json.dumps({"tcp_port": TCP_PORT}).encode(), addr)

def ssl_listener(user):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LISTEN_IP, TCP_PORT))
    server.listen()
    
    while True:
        connection, addr = server.accept()
        connection.settimeout(5)
        try:
            with user["server_context"].wrap_socket(connection, server_side=True) as tls:
                email = peer_email(tls)
                my_contacts = contacts.load_contacts(user["contacts_key"])
                if not my_contacts or email not in my_contacts:
                    continue

                command = tls.recv(4)
                if command == b"LIST":
                    key = tls.recv(1024)
                    user["session_keys"][email] = key
                    tls.sendall(b"yo")
                elif command == b"FILE":
                    tls.settimeout(60)
                    transfer.receive_file(tls, user, email)
        except (ssl.SSLError, OSError):
            connection.close()