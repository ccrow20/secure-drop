## How to run/Must Knows:
- Need Python 3 and the cryptography package
- Included Commands: add, list, send <email> <file>, exit, help
- Received files go into received folder
- To run it you can just do ./secure_drop and it will ask you to make an account if you dont 
    already have one or log in you do.
- To run it on one machine, in network.py the TCP_PORT must be different in the 2 folders files


## Security Features:
- password is stored in json (along with name email etc.). It is hashed 600,000 times and 
    salted. this prevents being able to hash once and check the password too fast
- Every user gets a key pair (private key/public key) and a certificate that is sent in order to
    prove you are who you say you are during connections Certificate is signed with ca.key in CA
    created by generate_keys.sh
- When typing your password on older versions of python no text will be shown while on newers
    verstion you will see '*' instead of whatever character you typed
- Contacts file is encrypted and decrytped using AES and a key that is derived from your
    password with something called PBKDF2 and uses its own salt. HMAC detected tampering with
    the file.
- Session keys, contacts key, and unlocked private key are only stored in memory and the 
    unlocked private key inside the TLS context.
- Running list created a random session key with every contact you have added, has added you
    back and is online. Sent through TLS, then used in send to ancrypt files again. Keys are
    lost on exit.
- Replay attacks are prevented using encrypted sequence numbers that cannot be tampered with
    because of Fernet. Each sequence number starts at a random value.
- Using SHA-256 files are checked to make sure they match what was sent and what was received
- All traffic ends up inside TLS to prevent sniffing. Names, emails, and files are not visible,
    and UDP broadcast only contains the TCP port.
- Received files are stripped to basename so senders cant write outside received folder
- During a TCP connection both sides must show a CA-signed certificate
- Listener will ignore anyone not in contacts
- Receiver must accept sent files
- Timeouts and try catch block throughout all code to prevent hanging and crashing

## Extra
- Run generate_key.sh once and use the same files produced for all programs. Do not rerun
    each time
- Program assumes CA is trusted
- Passphrase is hard coded into registration.py at the top
- Uses a test CA, would need to connect it to a real one for proper use
