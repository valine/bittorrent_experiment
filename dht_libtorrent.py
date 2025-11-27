#!/usr/bin/env python3
"""
Minimal BitTorrent DHT mutable value storage using libtorrent.
No classes, no threads, just functions and a simple loop.
"""

import libtorrent as lt
import time
import os

# pip install pynacl (for key generation)
from nacl.signing import SigningKey

# --- Key handling ---

def load_or_create_keys(key_file="dht_lt_key.bin"):
    """Load existing keypair or create new one."""
    if os.path.exists(key_file):
        with open(key_file, "rb") as f:
            seed = f.read(32)
        signing_key = SigningKey(seed)
        print(f"Loaded existing key from {key_file}")
    else:
        signing_key = SigningKey.generate()
        with open(key_file, "wb") as f:
            f.write(bytes(signing_key))
        print(f"Generated new key, saved to {key_file}")

    public_key = bytes(signing_key.verify_key)
    private_key = bytes(signing_key) + public_key  # ed25519 private key format for libtorrent
    return public_key, private_key

# --- DHT session setup ---

def create_session(port=6881):
    """Create a libtorrent session with DHT enabled."""
    settings = {
        "listen_interfaces": f"0.0.0.0:{port}",
        "enable_dht": True,
        "dht_bootstrap_nodes": "router.bittorrent.com:6881,dht.transmissionbt.com:6881,router.utorrent.com:6881",
    }
    ses = lt.session(settings)
    return ses

def get_dht_node_count(ses):
    """Get DHT node count using session stats."""
    ses.post_dht_stats()
    time.sleep(0.1)
    for alert in ses.pop_alerts():
        if isinstance(alert, lt.dht_stats_alert):
            return sum(len(bucket.num_nodes) if hasattr(bucket, 'num_nodes') else 0
                      for bucket in alert.routing_table) if alert.routing_table else 0
    # Fallback to deprecated status() if alert not received
    try:
        return ses.status().dht_nodes
    except:
        return 0

def wait_for_dht(ses, timeout=30):
    """Wait for DHT to be ready."""
    print("Waiting for DHT bootstrap...", end="", flush=True)
    start = time.time()
    while time.time() - start < timeout:
        node_count = get_dht_node_count(ses)
        if node_count > 0:
            print(f" ready ({node_count} nodes)")
            return True
        print(".", end="", flush=True)
        time.sleep(1)
    print(" timeout!")
    return False

# --- Mutable item operations ---

def dht_put(ses, public_key, private_key, value, salt=b""):
    """Store a mutable item in the DHT."""
    ses.dht_put_mutable_item(public_key, private_key, value, salt)

def dht_get(ses, public_key, salt=b"", timeout=10):
    """
    Retrieve a mutable item from the DHT.
    Returns dict with 'value', 'seq' or None if not found.
    """
    ses.dht_get_mutable_item(public_key, salt)

    start = time.time()
    while time.time() - start < timeout:
        alerts = ses.pop_alerts()
        for alert in alerts:
            if isinstance(alert, lt.dht_mutable_item_alert):
                if bytes(alert.key) == public_key:
                    return {
                        "value": alert.item,
                        "seq": alert.seq,
                    }
        time.sleep(0.1)
    return None

# --- Main ---

def main():
    print("=== BitTorrent DHT Mutable Value Demo (libtorrent) ===\n")

    # Load or create keypair
    public_key, private_key = load_or_create_keys()
    print(f"Public key: {public_key.hex()}")

    # Create session
    ses = create_session()
    print(f"Session created\n")

    # Wait for DHT
    if not wait_for_dht(ses):
        print("Failed to bootstrap DHT")
        return

    # Value to store
    salt = b"test"
    value = f"Hello from libtorrent! Time: {int(time.time())}"

    print(f"\nValue to store: {value}")
    print(f"Salt: {salt}\n")

    # Store the value
    print("Storing value to DHT...")
    dht_put(ses, public_key, private_key, value, salt)
    print("Put request sent")

    # Wait for propagation
    print("\nWaiting 5 seconds for propagation...")
    time.sleep(5)

    # Read it back
    print("Reading value from DHT...")
    result = dht_get(ses, public_key, salt, timeout=15)

    if result:
        print(f"\nRead back from DHT:")
        print(f"  value = {result['value']}")
        print(f"  seq   = {result['seq']}")
    else:
        print("\nCould not read value back (may need more time)")

    print("\nDone!")

if __name__ == "__main__":
    main()
