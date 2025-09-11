#!/usr/bin/env python3
"""
Servidor TCP demo que implementa la lógica de cifrado/descifrado basada en:
"Cryptography model to secure IoT device endpoints, based on polymorphic cipher OTP"
"""

import socket
import threading
import argparse
import json
import base64
import struct

# ---------- Parámetros de la implementación ----------
KEY_TABLE_SIZE = 5  # número de claves a generar por tabla (ajustable)
KEY_BITS = 64        # bits por clave (usamos 64 bits)
BYTE_MASK = 0xFF     #mascara de bits

# ---------- Utilidades de bytes/rotaciones ----------
def rol_byte(b, n):
    n = n % 8
    return ((b << n) & 0xFF) | ((b & 0xFF) >> (8 - n))

def ror_byte(b, n):
    n = n % 8
    return ((b & 0xFF) >> n) | ((b << (8 - n)) & 0xFF)

# ---------- Funciones de generación de claves (fs, fg, fm) ----------
def fs_func(p, s):
    # mezcla ligera: (p ^ s) + ((p * 3) ^ (s << 1)) modulo 2^KEY_BITS
    return ((p ^ s) + ((p * 3) ^ ((s << 1) & ((1 << KEY_BITS)-1)))) & ((1 << KEY_BITS)-1)

def fg_func(p0, q):
    # mezcla ligera para obtener key: (p0 * q) ^ (p0 + q)
    return ((p0 * q) ^ (p0 + q)) & ((1 << KEY_BITS)-1)

def fm_func(s, q):
    # muta el seed: rotación y suma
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

# ---------- Funciones reversibles (bytewise) ----------
# Todas las funciones reciben y devuelven bytes (bytearray). Son reversibles.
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


# Map de funciones y sus inversas (para de/encrypt)
REVERSIBLE_FUNCS = [
    ("xor", f_xor, f_xor),             # xor es su propia inversa
    ("rol", f_rol, f_ror),
    ("not", f_not, f_not),
    ("add", f_add, f_sub),
    ("swap", f_swap_halves, f_swap_halves)
]

# ---------- Helper: key -> key_bytes ----------
def key_to_bytes(key):
    # convertimos entero key (KEY_BITS) a bytes little-endian
    bsize = (KEY_BITS + 7) // 8
    return key.to_bytes(bsize, 'little')

# ---------- Cifrado/Descifrado usando PSN (nibble) para elegir secuencia ----------
def build_sequence_from_psn(psn, seq_len):
    # psn: 0..15 nibble. Construye una permutación simple para seleccionar las funciones.
    # Haremos: a partir de psn generamos un offset y un paso para recorrer la lista de funciones.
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
    # dividimos el payload en partes si queremos (paper lo hace) — aquí aplicamos secuencia sobre todo
    seq = build_sequence_from_psn(psn, seq_len=4)  # elegimos 4 pasos por mensaje (ejemplo)
    data = bytearray(payload_bytes)
    for idx in seq:
        fname, fwd, _ = REVERSIBLE_FUNCS[idx]
        data = fwd(data, key_b)
    return bytes(data)

def decrypt_payload(payload_bytes, key, psn):
    key_b = key_to_bytes(key)
    seq = build_sequence_from_psn(psn, seq_len=4)
    data = bytearray(payload_bytes)
    # aplicar funciones inversas en orden inverso
    for idx in reversed(seq):
        _, _, inv = REVERSIBLE_FUNCS[idx]
        data = inv(data, key_b)
    return bytes(data)

# ---------- Protocol framing: JSON per mensaje ----------
def make_message_dict(node_id, mtype, psn, payload_bytes):
    return {
        "node_id": node_id,
        "type": mtype,
        "psn": psn,
        "payload": base64.b64encode(payload_bytes).decode('ascii')
    }

def send_json(sock, obj):
    s = json.dumps(obj).encode('utf-8')
    # framing: send length (4 bytes) then payload
    sock.sendall(struct.pack("!I", len(s)))
    sock.sendall(s)

def recv_json(sock):
    # receive 4-byte length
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

# ---------- Server state ----------
class PeerState:
    def __init__(self):
        self.p = None
        self.q = None
        self.s = None
        self.node_id = None
        self.keys = []
        self.key_idx = 0

    def synchronized(self):
        return bool(self.keys)

# ---------- Thread to handle each client ----------
def handle_client(conn, addr):
    print(f"[+] Conexion entrante de {addr}")
    state = PeerState()
    try:
        while True:
            msg = recv_json(conn)
            if msg is None:
                print("[-] Cliente desconectado")
                break
            mtype = msg.get("type")
            node_id = msg.get("node_id")
            psn = int(msg.get("psn", 0)) & 0xF
            payload_b64 = msg.get("payload", "")
            payload = base64.b64decode(payload_b64) if payload_b64 else b""

            if mtype == "FCM":
                # First Contact Message: recibe P,Q,S,node_id
                info = json.loads(payload.decode('utf-8'))
                p = int(info["P"])
                q = int(info["Q"])
                s = int(info["S"])
                print(f"[FCM] recibido P={p} Q={q} S={s} from {node_id}")
                # generamos tabla de claves
                state.p, state.q, state.s, state.node_id = p, q, s, node_id
                state.keys = generate_key_table(p, q, s, n=KEY_TABLE_SIZE)
                print("Tabla de llaves:")
                print("**********************************")
                for k in state.keys:
                    print(k)
                print("**********************************")
                state.key_idx = 0
                # responder con ACK + nuestro node_id (aquí servimos como 'server' sin enviar P/Q; en producción enviaríamos los nuestros o confirmación)
                ack_payload = json.dumps({"status": "OK", "msg": "FCM_ACK"}).encode('utf-8')
                send_json(conn, make_message_dict("server", "FCM_ACK", 0, ack_payload))
                print("[*] Sincronizacion completada. Tabla de claves generada correctamente.")

            elif mtype == "RM":
                if not state.synchronized():
                    print("[-] Mensaje RM recibido sin sincronizacion (no hay keys generadas).")
                    # pedir KUM o enviar error
                    err = json.dumps({"error":"no_keys"}).encode('utf-8')
                    send_json(conn, make_message_dict("server", "ERROR", 0, err))
                    continue
                # usar la clave actual para descifrar
                key = state.keys[state.key_idx % len(state.keys)]
                state.key_idx += 1
                dec = decrypt_payload(payload, key, psn)
                print(f"[RM] Decrypted from {node_id} with PSN {psn}: {dec.decode('utf-8', errors='replace')}")
                # echo con 'ACK' cifrado usando la siguiente clave y nuevo PSN
                reply_text = f"ACK: received {len(dec)} bytes"
                reply_psn = (psn + 3) & 0xF
                reply_key = state.keys[state.key_idx % len(state.keys)]
                state.key_idx += 1
                enc_reply = encrypt_payload(reply_text.encode('utf-8'), reply_key, reply_psn)
                send_json(conn, make_message_dict("server", "RM_ACK", reply_psn, enc_reply))

            elif mtype == "LCM":
                print("[LCM] cierre pedido.")
                break

            elif mtype == "KUM":
                # pide actualizar tabla de claves: recibimos nuevos P,Q,S
                info = json.loads(payload.decode('utf-8'))
                p = int(info["P"])
                q = int(info["Q"])
                s = int(info["S"])
                state.p, state.q, state.s = p, q, s
                print("[KUM] Actualizando tabla de claves.")
                state.keys = generate_key_table(p, q, s, n=KEY_TABLE_SIZE)
                print("Nueva tabla de llaves:")
                print("**********************************")
                for k in state.keys:
                    print(k)
                print("**********************************")
                state.key_idx = 0
                ack_payload = json.dumps({"status":"KUM_OK"}).encode('utf-8')
                send_json(conn, make_message_dict("server", "KUM_ACK", 0, ack_payload))

            else:
                print("[?] Mensaje desconocido:", mtype)
                err = json.dumps({"error":"unknown_type"}).encode('utf-8')
                send_json(conn, make_message_dict("server", "ERROR", 0, err))

    except Exception as e:
        print("[!] Error en handler:", e)
    finally:
        conn.close()

# ---------- Main del servidor ----------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    print(f"[+] Server listening on {args.host}:{args.port}")
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("Cerrando servidor.")
    finally:
        srv.close()

if __name__ == "__main__":
    main()