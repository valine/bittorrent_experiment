#!/usr/bin/env python3
"""
Minimal BitTorrent DHT mutable value storage (BEP-44)
No classes, no threads, just functions and a simple loop.
"""

import socket
import hashlib
import os
import time

# pip install pynacl
from nacl.signing import SigningKey, VerifyKey
from nacl.encoding import RawEncoder

# --- Bencode ---

def bencode(obj):
    if isinstance(obj, int):
        return f"i{obj}e".encode()
    elif isinstance(obj, bytes):
        return f"{len(obj)}:".encode() + obj
    elif isinstance(obj, str):
        b = obj.encode()
        return f"{len(b)}:".encode() + b
    elif isinstance(obj, list):
        return b"l" + b"".join(bencode(i) for i in obj) + b"e"
    elif isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda x: x[0] if isinstance(x[0], bytes) else x[0].encode())
        return b"d" + b"".join(bencode(k) + bencode(v) for k, v in items) + b"e"
    raise TypeError(f"Cannot bencode {type(obj)}")

def bdecode(data, idx=0):
    if data[idx:idx+1] == b"i":
        end = data.index(b"e", idx)
        return int(data[idx+1:end]), end + 1
    elif data[idx:idx+1] == b"l":
        idx += 1
        lst = []
        while data[idx:idx+1] != b"e":
            val, idx = bdecode(data, idx)
            lst.append(val)
        return lst, idx + 1
    elif data[idx:idx+1] == b"d":
        idx += 1
        dct = {}
        while data[idx:idx+1] != b"e":
            key, idx = bdecode(data, idx)
            val, idx = bdecode(data, idx)
            dct[key] = val
        return dct, idx + 1
    elif data[idx:idx+1].isdigit():
        colon = data.index(b":", idx)
        length = int(data[idx:colon])
        start = colon + 1
        return data[start:start+length], start + length
    raise ValueError(f"Invalid bencode at {idx}")

def bdecode_msg(data):
    return bdecode(data, 0)[0]

# --- DHT Helpers ---

BOOTSTRAP_NODES = [
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
]

def random_node_id():
    return os.urandom(20)

def make_query(txn_id, query_type, args):
    return bencode({
        b"t": txn_id,
        b"y": b"q",
        b"q": query_type,
        b"a": args,
    })

def send_recv(sock, msg, addr, timeout=5):
    sock.sendto(msg, addr)
    sock.settimeout(timeout)
    try:
        data, from_addr = sock.recvfrom(4096)
        return bdecode_msg(data)
    except socket.timeout:
        return None

def ping(sock, addr, my_id):
    txn = os.urandom(2)
    msg = make_query(txn, b"ping", {b"id": my_id})
    return send_recv(sock, msg, addr)

def find_node(sock, addr, my_id, target):
    txn = os.urandom(2)
    msg = make_query(txn, b"find_node", {b"id": my_id, b"target": target})
    return send_recv(sock, msg, addr)

def get_peers_or_nodes(sock, addr, my_id, info_hash):
    """Generic get for finding nodes closer to a target."""
    txn = os.urandom(2)
    msg = make_query(txn, b"get", {b"id": my_id, b"target": info_hash})
    return send_recv(sock, msg, addr)

# --- BEP-44 Mutable Storage ---

def compute_target(public_key, salt=b""):
    """Target hash for mutable item = SHA1(public_key + salt)"""
    return hashlib.sha1(public_key + salt).digest()

def sign_mutable(signing_key, salt, seq, value):
    """
    Sign a mutable item per BEP-44.
    Signature is over: salt + seq + v (bencoded concatenation)
    """
    buf = b""
    if salt:
        buf += b"4:salt" + bencode(salt)
    buf += b"3:seqi" + str(seq).encode() + b"e"
    buf += b"1:v" + bencode(value)
    return signing_key.sign(buf, encoder=RawEncoder).signature

def dht_get(sock, addr, my_id, target):
    """BEP-44 get request"""
    txn = os.urandom(2)
    msg = make_query(txn, b"get", {b"id": my_id, b"target": target})
    return send_recv(sock, msg, addr)

def dht_put(sock, addr, my_id, public_key, salt, seq, sig, value, token):
    """BEP-44 put request for mutable item"""
    txn = os.urandom(2)
    args = {
        b"id": my_id,
        b"k": public_key,
        b"seq": seq,
        b"sig": sig,
        b"v": value,
        b"token": token,
    }
    if salt:
        args[b"salt"] = salt
    msg = make_query(txn, b"put", args)
    return send_recv(sock, msg, addr)

def parse_nodes(nodes_bytes):
    """Parse compact node info (20 byte id + 6 byte addr)"""
    nodes = []
    for i in range(0, len(nodes_bytes), 26):
        chunk = nodes_bytes[i:i+26]
        if len(chunk) < 26:
            break
        node_id = chunk[:20]
        ip = ".".join(str(b) for b in chunk[20:24])
        port = int.from_bytes(chunk[24:26], "big")
        nodes.append((node_id, ip, port))
    return nodes

def find_closest_nodes(sock, my_id, target, bootstrap=BOOTSTRAP_NODES, max_iterations=10):
    """
    Iteratively find nodes closest to target.
    Returns list of (node_id, ip, port) and any tokens received.
    """
    seen = set()
    to_query = [(None, addr[0], addr[1]) for addr in bootstrap]
    closest = []
    tokens = {}  # addr -> token

    for _ in range(max_iterations):
        if not to_query:
            break

        node_id, ip, port = to_query.pop(0)
        addr = (ip, port)

        if addr in seen:
            continue
        seen.add(addr)

        resp = dht_get(sock, addr, my_id, target)
        if not resp or b"r" not in resp:
            continue

        r = resp[b"r"]

        # Save token for later put
        if b"token" in r:
            tokens[addr] = r[b"token"]
            closest.append((r.get(b"id", node_id), ip, port))

        # Parse nodes to query next
        if b"nodes" in r:
            new_nodes = parse_nodes(r[b"nodes"])
            for n in new_nodes:
                n_addr = (n[1], n[2])
                if n_addr not in seen:
                    to_query.append(n)

        # If we found the value, return it
        if b"v" in r:
            return closest, tokens, r

    return closest, tokens, None

# --- Main ---

def main():
    print("=== BitTorrent DHT Mutable Value Demo ===\n")

    # Create or load keypair
    key_file = "dht_key.bin"
    if os.path.exists(key_file):
        with open(key_file, "rb") as f:
            signing_key = SigningKey(f.read())
        print(f"Loaded existing key from {key_file}")
    else:
        signing_key = SigningKey.generate()
        with open(key_file, "wb") as f:
            f.write(bytes(signing_key))
        print(f"Generated new key, saved to {key_file}")

    public_key = bytes(signing_key.verify_key)
    print(f"Public key: {public_key.hex()}")

    # Setup
    my_id = random_node_id()
    salt = b"test"  # Optional salt for namespacing
    target = compute_target(public_key, salt)
    print(f"Target hash: {target.hex()}")

    # Create UDP socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    local_port = sock.getsockname()[1]
    print(f"Listening on UDP port {local_port}\n")

    # Value to store
    value = b"Hello DHT! Time: " + str(int(time.time())).encode()
    seq = int(time.time())  # Use timestamp as sequence number

    print(f"Value to store: {value}")
    print(f"Sequence number: {seq}\n")

    # Sign the value
    sig = sign_mutable(signing_key, salt, seq, value)
    print(f"Signature: {sig.hex()[:32]}...\n")

    # Find nodes and get tokens
    print("Finding nodes closest to target...")
    closest, tokens, existing = find_closest_nodes(sock, my_id, target)
    print(f"Found {len(closest)} nodes with tokens\n")

    if existing:
        print("Found existing value in DHT:")
        print(f"  v = {existing.get(b'v')}")
        print(f"  seq = {existing.get(b'seq')}")
        print()

    # Store the value
    print("Storing value to DHT...")
    success_count = 0
    for addr, token in tokens.items():
        resp = dht_put(sock, addr, my_id, public_key, salt, seq, sig, value, token)
        if resp and resp.get(b"y") == b"r":
            success_count += 1
            print(f"  Stored to {addr[0]}:{addr[1]}")
        elif resp and b"e" in resp:
            print(f"  Error from {addr[0]}:{addr[1]}: {resp[b'e']}")

    print(f"\nSuccessfully stored to {success_count} nodes\n")

    # Wait a moment then read it back
    print("Waiting 2 seconds then reading back...")
    time.sleep(2)

    closest2, tokens2, found = find_closest_nodes(sock, my_id, target)
    if found and b"v" in found:
        print(f"\nRead back from DHT:")
        print(f"  v = {found[b'v']}")
        print(f"  seq = {found.get(b'seq')}")

        # Verify signature
        if b"sig" in found and b"k" in found:
            try:
                vk = VerifyKey(found[b"k"])
                buf = b""
                if salt:
                    buf += b"4:salt" + bencode(salt)
                buf += b"3:seqi" + str(found[b"seq"]).encode() + b"e"
                buf += b"1:v" + bencode(found[b"v"])
                vk.verify(buf, found[b"sig"])
                print("  Signature: VALID")
            except Exception as e:
                print(f"  Signature: INVALID ({e})")
    else:
        print("\nCould not read value back (may need more time to propagate)")

    sock.close()
    print("\nDone!")

if __name__ == "__main__":
    main()
