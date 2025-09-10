#!/usr/bin/env python3
"""
Cliente demo que se conecta al server.py y realiza:
 - FCM (envía P,Q,S,node_id)
 - Envía algunos RM cifrados y KUM
 - Espera ACKs descifrando con su tabla de claves
(implementa la misma lógica de generación de claves y funciones).
"""

import socket
import argparse
import json
import struct
import base64
import time
import random

# Importamos las mismas funciones que en server (para que el cliente haga la misma generación/transformaciones).
# Para simplicidad en este demo se copy-pastean versiones locales (idénticas).
KEY_TABLE_SIZE = 5
KEY_BITS = 64

def rol_byte(b, n):
    n = n % 8
    return ((b << n) & 0xFF) | ((b & 0xFF) >> (8 - n))

def ror_byte(b, n):
    n = n % 8
    return ((b & 0xFF) >> n) | ((b << (8 - n)) & 0xFF)

def fs_func(p, s):
    return ((p ^ s) + ((p * 3) ^ ((s << 1) & ((1 << KEY_BITS)-1)))) & ((1 << KEY_BITS)-1)

def fg_func(p0, q):
    return ((p0 * q) ^ (p0 + q)) & ((1 << KEY_BITS)-1)

def fm_func(s, q):
    return ((s << 1) ^ (q >> 1) ^ 0xA5A5A5A5) & ((1 << KEY_BITS)-1)

def generate_key_table(p, q, s, n=KEY_TABLE_SIZE):
    keys = []
    seed = s & ((1 << KEY_BITS)-1)
    for i in range(n):
        p0 = fs_func(p + i, seed)
        key = fg_func(p0, q + i)
        keys.append(key & ((1 << KEY_BITS)-1))
        seed = fm_func(seed, q + i)
    return keys

def f_xor(data, key_bytes):
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ key_bytes[i % len(key_bytes)]
    return out

def f_rol(data, key_bytes):
    out = bytearray(len(data))
    for i, b in enumerate(data):
        n = key_bytes[i % len(key_bytes)] & 7
        out[i] = rol_byte(b, n)
    return out

def f_ror(data, key_bytes):
    out = bytearray(len(data))
    for i, b in enumerate(data):
        n = key_bytes[i % len(key_bytes)] & 7
        out[i] = ror_byte(b, n)
    return out

def f_not(data, _):
    return bytearray((~b) & 0xFF for b in data)

def f_add(data, key_bytes):
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = (b + key_bytes[i % len(key_bytes)]) & 0xFF
    return out

def f_sub(data, key_bytes):
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = (b - key_bytes[i % len(key_bytes)]) & 0xFF
    return out

def f_swap_halves(data, _):
    L = len(data)//2
    return data[L:] + data[:L]

REVERSIBLE_FUNCS = [
    ("xor", f_xor, f_xor),
    ("rol", f_rol, f_ror),
    ("not", f_not, f_not),
    ("add", f_add, f_sub),
    ("swap", f_swap_halves, f_swap_halves)
]

def key_to_bytes(key):
    bsize = (KEY_BITS + 7) // 8
    return key.to_bytes(bsize, 'little')

def build_sequence_from_psn(psn, seq_len):
    offset = psn % len(REVERSIBLE_FUNCS)
    step = (psn // len(REVERSIBLE_FUNCS)) + 1
    seq = []
    cur = offset
    for _ in range(seq_len):
        seq.append(cur % len(REVERSIBLE_FUNCS))
        cur += step
    return seq

def encrypt_payload(payload_bytes, key, psn):
    key_b = key_to_bytes(key)
    seq = build_sequence_from_psn(psn, seq_len=4)
    data = bytearray(payload_bytes)
    for idx in seq:
        _, fwd, _ = REVERSIBLE_FUNCS[idx]
        data = fwd(data, key_b)
    return bytes(data)

def decrypt_payload(payload_bytes, key, psn):
    key_b = key_to_bytes(key)
    seq = build_sequence_from_psn(psn, seq_len=4)
    data = bytearray(payload_bytes)
    for idx in reversed(seq):
        _, _, inv = REVERSIBLE_FUNCS[idx]
        data = inv(data, key_b)
    return bytes(data)

import socket

def send_json(sock, obj):
    s = json.dumps(obj).encode('utf-8')
    sock.sendall(struct.pack("!I", len(s)))
    sock.sendall(s)

def recv_json(sock):
    hdr = recvall(sock, 4)
    if not hdr:
        return None
    (L,) = struct.unpack("!I", hdr)
    data = recvall(sock, L)
    if not data:
        return None
    return json.loads(data.decode('utf-8'))

def recvall(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out.extend(chunk)
    return bytes(out)

def make_message_dict(node_id, mtype, psn, payload_bytes):
    return {
        "node_id": node_id,
        "type": mtype,
        "psn": psn,
        "payload": base64.b64encode(payload_bytes).decode('ascii')
    }

def client_main(host, port, node_id="cliente1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))
    print(f"[+] Conectado a {host}:{port}")

    # Generamos P,Q,S 
    P = random.randint(1000, 1000000)
    Q = random.randint(1000, 1000000)
    S = random.randint(0, (1<<KEY_BITS)-1)

    # Enviamos FCM con P,Q,S
    payload = json.dumps({"P": str(P), "Q": str(Q), "S": str(S)}).encode('utf-8')
    send_json(s, make_message_dict(node_id, "FCM", 0, payload))
    print("[FCM] enviado P,Q,S al server.")

    # Esperar respuesta (ACK)
    resp = recv_json(s)
    print("Resp:", resp)

    # Generar nuestra tabla de claves local (ambos deben generar idéntica por diseñol)
    keys = generate_key_table(P, Q, S, n=KEY_TABLE_SIZE)
    print("Tabla de llaves:")
    print("**********************************")
    for k in keys:
        print(k)
    print("**********************************")
    key_idx = 0

    # Enviar algunos mensajes RM cifrados
    mensajes = ["Hola server", "mensaje1", "mensaje2", "mensaje final"]
    for i, text in enumerate(mensajes):
        if text=="mensaje2":
            # Generamos P,Q,S (en el paper estos pueden venir de TRNG/param físicos; aquí pseudoaleatorios)
            P = random.randint(1000, 1000000)
            Q = random.randint(1000, 1000000)
            S = random.randint(0, (1<<KEY_BITS)-1)

            # Enviamos FCM con P,Q,S
            payload = json.dumps({"P": str(P), "Q": str(Q), "S": str(S)}).encode('utf-8')
            send_json(s, make_message_dict(node_id, "KUM", 0, payload))
            print("[KUM] enviado nuevos P,Q,S al server.")

            # Esperar respuesta (ACK)
            resp = recv_json(s)
            print("Resp:", resp)

            # Generar nuestra tabla de claves local (ambos deben generar idéntica por diseñol)
            keys = generate_key_table(P, Q, S, n=KEY_TABLE_SIZE)
            print("nueva tabla de llaves:")
            print("**********************************")
            for k in keys:
              print(k)
            print("**********************************")
            key_idx = 0
        psn = (random.randint(0, 15)) & 0xF
        key = keys[key_idx % len(keys)]; key_idx += 1
        enc = encrypt_payload(text.encode('utf-8'), key, psn)
        send_json(s, make_message_dict(node_id, "RM", psn, enc))
        print(f"[RM] enviado: '{text}' (psn={psn})")
        # recibir ACK
        ack = recv_json(s)
        if ack:
            ack_psn = int(ack.get("psn",0)) & 0xF
            ack_payload = base64.b64decode(ack.get("payload",""))
            # usar siguiente key para descifrar ACK
            ack_key = keys[key_idx % len(keys)]; key_idx += 1
            dec = decrypt_payload(ack_payload, ack_key, ack_psn)
            print("[ACK descifrado]:", dec.decode('utf-8', errors='replace'))
        time.sleep(0.5)

    # enviar LCM (cierre)
    send_json(s, make_message_dict(node_id, "LCM", 0, b""))
    s.close()
    print("Conexion cerrada.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    client_main(args.host, args.port)
