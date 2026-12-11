# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for setting up multisig descriptor wallets."""

from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[1] / "test" / "functional"))

from test_framework.descriptors import (  # noqa: E402
    descsum_create,
    descriptor_args,
    split_key_expression,
)
# See MAX_PUBKEYS_PER_MULTISIG in src/script/script.h.
MAX_KEYS = 20
MULTIPATH_SUFFIX = "/<0;1>/*"

def setup(name):
    """init a new multisig wallet."""
    return {
        "name": name,
        "cosigners": [],
        "descriptor": None,
    }


def create_wallet(rpc, name, *, holds_key=True):
    """Create a blank signing or watch-only wallet and return its name."""
    rpc.createwallet(wallet_name=name, blank=True, disable_private_keys=not holds_key)
    return name


def account_path(chain):
    coin_type = 0 if chain == "main" else 1
    return f"m/87h/{coin_type}h/0h"


def generate_key(rpc):
    """Generate an HD key and derive its BIP 87 key expression."""
    master_xpub = rpc.addhdkey()["xpub"]
    derivation = account_path(rpc.getblockchaininfo()["chain"])
    key = rpc.derivehdkey(derivation, hdkey=master_xpub)
    return f"{key['origin']}{key['xpub']}"

def validate_key(rpc, key):
    """Return a canonical public cosigner key at the expected derivation path."""
    # An RPC exposing the standalone C++ parser from #35918 could replace
    # the pkh() wrapper used to validate and canonicalize keys here.
    try:
        info = rpc.getdescriptorinfo(f"pkh({key})")
    except Exception as e:
        raise ValueError(f"Invalid key '{key}': {e}") from e
    if info["hasprivatekeys"]:
        raise ValueError(f"Key '{key}' contains private key; only public keys may be shared with cosigners")
    if "multipath_expansion" in info:
        raise ValueError(f"Key '{key}' must not specify a multipath derivation")

    (canonical,) = descriptor_args(info["descriptor"].replace("'", "h"), "pkh")
    fingerprint, origin_path, key_and_suffix = split_key_expression(canonical)
    if fingerprint is None:
        raise ValueError(f"Key '{key}' must include key origin information, formatted [fingerprint/path]xpub")
    if "/" in key_and_suffix:
        raise ValueError(f"Key '{key}' must not specify a derivation path")

    path = f"m/{origin_path}"
    expected = account_path(rpc.getblockchaininfo()["chain"])
    if path != expected:
        raise ValueError(f"Key '{key}' is derived at {path}, but the wizard uses the BIP 87 path {expected}")
    return canonical


def add_cosigner(rpc, setup, name, key):
    """Record a validated cosigner by name and return any warnings.

    Cosigner names live in the setup. #36126 would let the wallet persist
    labels for master keys it knows.
    """
    canonical = validate_key(rpc, key)
    if any(cosigner["name"] == name for cosigner in setup["cosigners"]):
        raise ValueError(f"There is already a cosigner called {name}")
    fingerprint, _, xpub = split_key_expression(canonical)
    warnings = []
    for cosigner in setup["cosigners"]:
        other_fingerprint, _, other_xpub = split_key_expression(cosigner["key"])
        if other_xpub == xpub:
            raise ValueError(f"Duplicate key: already added as {cosigner['name']}")
        if other_fingerprint == fingerprint:
            warnings.append(f"Key has the same fingerprint as {cosigner['name']}")

    setup["cosigners"].append({"name": name, "key": canonical})
    return warnings

def assemble(rpc, setup, threshold):
    """Build and checksum a ranged native SegWit multisig descriptor."""
    keys = [cosigner["key"] for cosigner in setup["cosigners"]]
    n = len(keys)
    if n < 2:
        raise ValueError("A multisig requires at least 2 keys")
    if n > MAX_KEYS:
        raise ValueError(f"A multisig cannot have more than {MAX_KEYS} keys, {n} were provided")
    if threshold < 1 or threshold > n:
        raise ValueError(f"The threshold must be between 1 and {n}, {threshold} was provided")

    paths = ",".join(f"{key}{MULTIPATH_SUFFIX}" for key in keys)
    # An RPC using CreateMultisigDescriptor() from #36143 could build
    # and checksum this descriptor.
    descriptor = f"wsh(sortedmulti({threshold},{paths}))"

    try:
        info = rpc.getdescriptorinfo(descriptor)
    except Exception as e:
        raise ValueError(f"Invalid descriptor: {e}") from e
    if len(info.get("multipath_expansion", [])) != 2:
        raise ValueError("Descriptor did not expand to a receive and a change path")

    setup["descriptor"] = descsum_create(descriptor)
    return setup["descriptor"]

def parse_multi(expression):
    """Extract the keys from a validated sortedmulti descriptor."""
    sub_expressions = descriptor_args(expression, "sortedmulti")
    if sub_expressions is None:
        raise ValueError(f"Expected sortedmulti(...), got: {expression}")
    _, *keys = sub_expressions
    if len(keys) < 2:
        raise ValueError("A multisig requires at least 2 keys")
    stripped = []
    for key in keys:
        if not key.endswith(MULTIPATH_SUFFIX):
            raise ValueError(f"Key '{key}' does not derive over {MULTIPATH_SUFFIX}")
        stripped.append(key[:-len(MULTIPATH_SUFFIX)])
    return stripped


def analyze_descriptor(rpc, descriptor):
    """Extract the multisig keys and checksum-free descriptor body."""
    try:
        info = rpc.getdescriptorinfo(descriptor)
    except Exception as e:
        raise ValueError(f"Invalid descriptor: {e}") from e
    if len(info.get("multipath_expansion", [])) != 2:
        raise ValueError("Descriptor does not expand to a receive and a change path")

    # getdescriptorinfo currently returns the first expansion as "descriptor".
    # With #36442, that field would contain the full public multipath descriptor.
    # Normalize hardened markers so the import workaround can match key expressions.
    body = descriptor.split("#", 1)[0].replace("'", "h")
    script = descriptor_args(body, "wsh")
    if script is None or len(script) != 1:
        raise ValueError("Expected a wsh() multisig descriptor")
    keys = parse_multi(script[0])
    return {"keys": keys, "descriptor": body}


def unused_hdkeys(rpc):
    return [hdkey["xpub"] for hdkey in rpc.gethdkeys()
            if any(desc["desc"].startswith("unused(") for desc in hdkey["descriptors"])]


def find_own_key(rpc, keys, *, private=False):
    """Find matching key expressions, using the wallet's unused keys by default."""
    found = []
    for master in unused_hdkeys(rpc):
        for candidate in keys:
            fingerprint, origin_path, xpub = split_key_expression(candidate)
            if xpub == master:
                path = "m"
            elif fingerprint is not None:
                path = f"m/{origin_path}"
            else:
                continue

            if path != "m":
                key = rpc.derivehdkey(path, hdkey=master)
                if f"{key['origin']}{key['xpub']}".replace("'", "h") != candidate:
                    continue
            match = {"key": candidate}
            if private:
                # Fetch the xprv only when importing a matching key.
                key = rpc.derivehdkey(path, hdkey=master, private=True)
                origin = candidate.removesuffix(xpub)
                match["private_key"] = f"{origin}{key['xprv']}"
            found.append(match)
    return found


def verify(rpc, setup):
    """Check whether the wallet can contribute a key to the shared descriptor."""
    if not setup["descriptor"]:
        raise ValueError("There is no descriptor to verify yet")
    policy = analyze_descriptor(rpc, setup["descriptor"])
    return {"holds_your_key": bool(find_own_key(rpc, policy["keys"]))}


def import_descriptor(rpc, setup):
    """Import the shared descriptor into this wallet and return any warnings."""
    if not setup["descriptor"]:
        raise ValueError("There is no descriptor to import yet")
    policy = analyze_descriptor(rpc, setup["descriptor"])
    info = rpc.getwalletinfo()
    if info.get("unlocked_until") == 0:
        raise ValueError("This wallet is encrypted and locked; unlock it with walletpassphrase")
    ours = find_own_key(rpc, policy["keys"], private=True)
    if not ours and info["private_keys_enabled"]:
        raise ValueError("This wallet holds none of the keys in the descriptor, so it cannot import it; a wallet that only watches the multisig needs disable_private_keys")

    # PR #35377 would let a wallet that already holds the matching key
    # import the public descriptor directly and keep the xprv inside Core.
    body = policy["descriptor"]
    for own in ours:
        body = body.replace(own["key"], own["private_key"])
    descriptor = descsum_create(body)
    # The wallet stores the receive and change expansions separately.
    # PR #36444 would let listdescriptors recover the shared multipath descriptor,
    # for example to compare or register the policy with a hardware signer.
    result = rpc.importdescriptors([{"desc": descriptor, "active": True, "timestamp": "now"}])[0]
    if not result["success"]:
        raise ValueError(f"Import failed: {result['error']['message']}")
    return result.get("warnings", [])
