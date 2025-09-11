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
    n = len(data)
    L = n // 2
    if n % 2 == 0:
        # n par: swap simple
        return data[L:] + data[:L]
    else:
        # n impar: dejar el byte central en su sitio
        # [0..L-1] [L] [L+1..n-1]  ->  [L+1..n-1] [L] [0..L-1]
        return data[L+1:] + data[L:L+1] + data[:L]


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

    # -------- FCM --------
    P = random.randint(1000, 1000000)
    Q = random.randint(1000, 1000000)
    S = random.randint(0, (1<<KEY_BITS)-1)

    payload = json.dumps({"P": str(P), "Q": str(Q), "S": str(S)}).encode('utf-8')
    send_json(s, make_message_dict(node_id, "FCM", 0, payload))
    print("[FCM] enviado P,Q,S al server.")

    resp = recv_json(s)            # FCM_ACK (texto en claro encapsulado en JSON)
    print("Resp:", resp)

    # NOTE: Tras FCM, generar tabla y reiniciar índice (no consumir llaves)
    keys = generate_key_table(P, Q, S, n=KEY_TABLE_SIZE)
    print("Tabla de llaves:")
    print("**********************************")
    for k in keys:
        print(k)
    print("**********************************")
    key_idx = 0

    # -------- Bucle de RMs --------
    mensajes = ["Hola", "mensaje1", "mensaje2", "mensaje final"]
    for text in mensajes:
        # (Opcional) Forzar KUM justo antes de "mensaje2"
        if text == "mensaje2":
            newP = random.randint(1000, 1000000)
            newQ = random.randint(1000, 1000000)
            newS = random.randint(0, (1<<KEY_BITS)-1)

            kum_payload = json.dumps({"P": str(newP), "Q": str(newQ), "S": str(newS)}).encode('utf-8')
            send_json(s, make_message_dict(node_id, "KUM", 0, kum_payload))
            print("[KUM] enviado nuevos P,Q,S al server.")

            kum_resp = recv_json(s)   # KUM_ACK (texto en claro encapsulado en JSON)
            print("Resp:", kum_resp)

            # NOTE: Tras KUM, regenerar tabla y reiniciar índice (no consumir llaves)
            keys = generate_key_table(newP, newQ, newS, n=KEY_TABLE_SIZE)
            print("nueva tabla de llaves:")
            print("**********************************")
            for k in keys:
                print(k)
            print("**********************************")
            key_idx = 0

        # Enviar RM con PSN aleatorio (0..15)
        psn = random.randint(0, 15) & 0xF

        # Consumir llave para ENVIAR
        key_out = keys[key_idx % len(keys)]
        # DEBUG: print(f"[DEBUG] ENVIAR: key_idx_out={key_idx%len(keys)}, psn={psn}")
        key_idx += 1

        enc = encrypt_payload(text.encode('utf-8'), key_out, psn)
        send_json(s, make_message_dict(node_id, "RM", psn, enc))
        print(f"[RM] enviado: '{text}' (psn={psn})")

        # Recibir ACK
        ack = recv_json(s)
        if ack and ack.get("type") == "RM_ACK":
            ack_psn = int(ack.get("psn", 0)) & 0xF
            ack_payload = base64.b64decode(ack.get("payload", ""))

            # Consumir SIGUIENTE llave para RECIBIR
            key_in = keys[key_idx % len(keys)]
            # DEBUG: print(f"[DEBUG] RECIBIR: key_idx_in={key_idx%len(keys)}, ack_psn={ack_psn}")
            key_idx += 1

            dec = decrypt_payload(ack_payload, key_in, ack_psn)
            print("[ACK descifrado]:", dec.decode('utf-8', errors='replace'))
        else:
            print("[!] Respuesta inesperada o vacía:", ack)

        time.sleep(0.3)

    # -------- Cerrar --------
    send_json(s, make_message_dict(node_id, "LCM", 0, b""))
    s.close()
    print("Conexion cerrada.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    client_main(args.host, args.port)
