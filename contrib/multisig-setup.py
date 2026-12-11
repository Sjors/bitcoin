# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for setting up multisig descriptor wallets."""

from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[1] / "test" / "functional"))

from test_framework.address import base58_to_byte  # noqa: E402
from test_framework.descriptors import (  # noqa: E402
    descsum_create,
    descriptor_args,
    split_key_expression,
)
from test_framework.key import (  # noqa: E402
    H_POINT as NUMS_H,
    NUMS_H_XPUB,
)

KEY_PATH_MUSIG = "musig"
KEY_PATH_NUMS = "nums"
# src/script/script.h defines MAX_PUBKEYS_PER_MULTISIG (20) for SegWit
# sortedmulti and MAX_PUBKEYS_PER_MULTI_A (999) for Taproot sortedmulti_a.
# The Taproot limit comes from the Tapscript stack limit.
MAX_KEYS = {"bech32": 20, "bech32m": 999}
MULTIPATH_SUFFIX = "/<0;1>/*"

def setup(name):
    """init a new multisig wallet."""
    return {
        "name": name,
        "threshold": None,
        "type": None,
        "cosigners": [],
        "descriptor": None,
    }


def create_wallet(rpc, name, *, holds_key=True, passphrase=None):
    """Create the local wallet for multisig wallet name.

    A participant that contributes a key needs private keys enabled, both to hold that key and to sign.
    A coordinator that contributes no key passes holds_key=False and gets a watch-only wallet.

    Returns the wallet name, which is local and not part of the setup.
    """
    if passphrase is not None and not holds_key:
        raise ValueError("passphrase only applies to a wallet that holds a key")
    options = {} if passphrase is None else {"passphrase": passphrase}
    rpc.createwallet(wallet_name=name, blank=True, disable_private_keys=not holds_key, **options)
    return name


def account_path(chain, account=0):
    coin_type = 0 if chain == "main" else 1
    return f"m/87h/{coin_type}h/{account}h"


def generate_key(rpc, *, account=0):
    """Generate an HD key and derive its BIP 87 key expression."""
    master_xpub = rpc.addhdkey()["xpub"]
    derivation = account_path(rpc.getblockchaininfo()["chain"], account)
    key = rpc.derivehdkey(derivation, hdkey=master_xpub)
    return f"{key['origin']}{key['xpub']}"

def validate_key(rpc, key, *, account=0):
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
    expected = account_path(rpc.getblockchaininfo()["chain"], account)
    if path != expected:
        raise ValueError(f"Key '{key}' is derived at {path}, but the wizard uses the BIP 87 path {expected}")
    return canonical


def add_cosigner(rpc, setup, name, key, *, account=0):
    """Record a validated cosigner by name and return any warnings.

    Cosigner names live in the setup. #36126 would let the wallet persist
    labels for master keys it knows.
    """
    canonical = validate_key(rpc, key, account=account)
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

def build_descriptor(keys, threshold, address_type, *, key_path_only=False):
    """Build the descriptor string, without its checksum."""
    if key_path_only:
        return f"tr(musig({','.join(keys)}){MULTIPATH_SUFFIX})"
    paths = ",".join(f"{key}{MULTIPATH_SUFFIX}" for key in keys)
    if address_type == "bech32":
        # An RPC using CreateMultisigDescriptor() from #36143 could build
        # and checksum this descriptor.
        return f"wsh(sortedmulti({threshold},{paths}))"
    aggregate = f"musig({','.join(keys)})"
    return f"tr({aggregate}{MULTIPATH_SUFFIX},sortedmulti_a({threshold},{paths}))"


def assemble(rpc, setup, threshold, address_type="bech32", *, key_path_only=False):
    """Build the shared descriptor from the collected keys.

    address_type is "bech32" for wsh(sortedmulti(...)) or
    "bech32m" for a taproot descriptor tr(musig(), sortedmulti_a(...)).

    The Taproot key path is a MuSig2 aggregate of all n keys. An N-of-N
    setup can use the key path alone.

    Records and returns the descriptor with its checksum.
    """
    if address_type not in MAX_KEYS:
        raise ValueError("Unsupported address type")
    keys = [cosigner["key"] for cosigner in setup["cosigners"]]
    n = len(keys)
    if n < 2:
        raise ValueError("A multisig requires at least 2 keys")
    if not key_path_only and n > MAX_KEYS[address_type]:
        raise ValueError(f"A multisig cannot have more than {MAX_KEYS[address_type]} keys, {n} were provided")
    if threshold < 1 or threshold > n:
        raise ValueError(f"The threshold must be between 1 and {n}, {threshold} was provided")

    if key_path_only and (address_type != "bech32m" or threshold != n):
        raise ValueError("A MuSig2 key-path-only setup requires all participants to sign.")

    descriptor = build_descriptor(keys, threshold, address_type, key_path_only=key_path_only)

    try:
        info = rpc.getdescriptorinfo(descriptor)
    except Exception as e:
        raise ValueError(f"Invalid descriptor: {e}") from e
    if len(info.get("multipath_expansion", [])) != 2:
        raise ValueError("Descriptor did not expand to a receive and a change path")

    setup["threshold"] = threshold
    setup["type"] = address_type
    setup["descriptor"] = descsum_create(descriptor)
    return setup["descriptor"]

def parse_multi(expression, node):
    """Parse a sortedmulti(k,key,...) or sortedmulti_a(k,key,...) node."""
    sub_expressions = descriptor_args(expression, node)
    if sub_expressions is None:
        raise ValueError(f"Expected {node}(...), got: {expression}")
    threshold, *keys = sub_expressions
    if not threshold.isdigit():
        raise ValueError(f"Threshold is not a number: {threshold}")
    if len(keys) < 2:
        raise ValueError("A multisig requires at least 2 keys")
    stripped = []
    for key in keys:
        if not key.endswith(MULTIPATH_SUFFIX):
            raise ValueError(f"Key '{key}' does not derive over {MULTIPATH_SUFFIX}")
        stripped.append(key[:-len(MULTIPATH_SUFFIX)])
    return int(threshold), stripped


def xpub_data(key):
    """Decode a Core-validated extended public key expression."""
    _, _, xpub = split_key_expression(key)
    if not xpub.startswith(("xpub", "tpub")) or "/" in xpub:
        raise ValueError("Provide the extended public key at the selected derivation path.")
    # base58_to_byte strips the first of the four extended-key version bytes.
    data, _ = base58_to_byte(xpub)
    return data


def analyze_descriptor(rpc, descriptor):
    """Extract the spending policy from wsh(sortedmulti(...)) or tr(KEY,sortedmulti_a(...)).

    An N-of-N Taproot descriptor may also use only a MuSig2 key path.
    With a script path, KEY must aggregate every leaf key or be the NUMS point.
    The returned descriptor body uses h for hardened markers and omits the checksum.
    """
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
    if script is not None:
        if len(script) != 1:
            raise ValueError("wsh() takes a single script")
        threshold, keys = parse_multi(script[0], "sortedmulti")
        return {"address_type": "bech32", "threshold": threshold, "keys": keys, "key_path": None, "descriptor": body}

    tree = descriptor_args(body, "tr")
    if tree is None:
        raise ValueError("Not a wsh() or tr() descriptor")
    internal = tree[0]
    participants = None
    if internal.endswith(MULTIPATH_SUFFIX):
        participants = descriptor_args(internal.removesuffix(MULTIPATH_SUFFIX), "musig")
    if len(tree) == 1:
        if participants is None or len(participants) < 2:
            raise ValueError("Expected a ranged MuSig2 key path with at least two keys.")
        if len({xpub_data(key)[-32:] for key in participants}) != len(participants):
            raise ValueError("Every MuSig2 participant must have a distinct key.")
        return {
            "address_type": "bech32m",
            "threshold": len(participants),
            "keys": participants,
            "key_path": KEY_PATH_MUSIG,
            "descriptor": body,
        }
    if len(tree) != 2:
        raise ValueError("Taproot descriptor must be tr(KEY,sortedmulti_a(...))")
    threshold, keys = parse_multi(tree[1], "sortedmulti_a")
    if participants is not None and sorted(participants) == sorted(keys):
        # MuSigPubkeyProvider sorts the participants before aggregating them
        # (BIP 390), so the order they are written in does not matter.
        key_path = KEY_PATH_MUSIG
    elif internal in (NUMS_H, NUMS_H_XPUB):
        key_path = KEY_PATH_NUMS
    else:
        raise ValueError("Taproot key path is neither musig() of exactly the keys in the leaf nor the NUMS point, so it may be spendable on its own")
    return {"address_type": "bech32m", "threshold": threshold, "keys": keys, "key_path": key_path, "descriptor": body}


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
    """Check the descriptor we are about to import.

    Reports what the descriptor requires to spend, which cosigner we are, and the first receive address,
    which the participants compare with each other out of band.

    Names are local, so any cosigner we have no name for is reported by
    fingerprint.
    """
    if not setup["descriptor"]:
        raise ValueError("There is no descriptor to verify yet")
    # The descriptor preflight work tracked in #35645 could move policy
    # analysis and the wallet ownership check behind a Core API.
    policy = analyze_descriptor(rpc, setup["descriptor"])
    ours = {own["key"] for own in find_own_key(rpc, policy["keys"])}
    names = {cosigner["key"]: cosigner["name"] for cosigner in setup["cosigners"]}
    receive, _change = rpc.deriveaddresses(setup["descriptor"], 0)

    return {
        "name": setup["name"],
        "type": policy["address_type"],
        "threshold": policy["threshold"],
        "cosigners": [{"name": names.get(key), "fingerprint": key[1:9], "yours": key in ours}
                      for key in policy["keys"]],
        "holds_your_key": bool(ours),
        "key_path": policy["key_path"],
        "first_address": receive[0],
    }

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
