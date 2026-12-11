#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run ./contrib/multisig-setup.py --help for usage."""

import argparse
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from getpass import getpass
from itertools import combinations, count
import json
from math import comb
from pathlib import Path
import re
import shlex
import subprocess
import sys

sys.path.append(str(Path(__file__).resolve().parents[1] / "test" / "functional"))

from test_framework.address import base58_to_byte  # noqa: E402
from test_framework.descriptors import (  # noqa: E402
    descsum_create,
    descriptor_args,
    split_descriptor_args,
    split_key_expression,
)
from test_framework.extendedkey import BIP32_HARDENED  # noqa: E402
from test_framework.key import (  # noqa: E402
    H_POINT as NUMS_H,
    NUMS_H_XPUB,
)
from test_framework.script import (  # noqa: E402
    LOCKTIME_THRESHOLD,
    SEQUENCE_LOCKTIME_MASK,
    hash160,
)
from test_framework.wallet_util import WalletUnlock  # noqa: E402

KEY_PATH_MUSIG = "musig"
KEY_PATH_NUMS = "nums"
# src/script/script.h defines MAX_PUBKEYS_PER_MULTISIG (20) for SegWit
# sortedmulti and MAX_PUBKEYS_PER_MULTI_A (999) for Taproot sortedmulti_a.
# The Taproot limit comes from the Tapscript stack limit.
MAX_KEYS = {"bech32": 20, "bech32m": 999}
MULTIPATH_SUFFIX = "/<0;1>/*"
# Matches DEFAULT_KEYPOOL_SIZE in src/wallet/scriptpubkeyman.h.
DEFAULT_KEYPOOL_SIZE = 1000
# Miniscript after() requires a positive signed 32-bit value.
MAX_ABSOLUTE_LOCKTIME = (1 << 31) - 1
# Core expands the leaves for each keypool entry. Bound the total key
# occurrences in a fallback before building a combinatorial tree.
MAX_FALLBACK_KEY_OCCURRENCES = 10_000


@dataclass(frozen=True)
class ScriptPath:
    threshold: int
    lock: str | None = None
    locktime: int = 0
    # Leaf layout doesn't change the spending conditions.
    use_signer_sets: bool = field(default=False, compare=False)


def check_script_path(path, key_count):
    if not 1 <= path.threshold <= key_count:
        raise ValueError(f"The threshold must be between 1 and {key_count}, {path.threshold} was provided")
    if path.lock is None and path.locktime == 0:
        return
    if path.lock == "older" and 1 <= path.locktime <= SEQUENCE_LOCKTIME_MASK:
        return
    if path.lock == "after" and 1 <= path.locktime <= MAX_ABSOLUTE_LOCKTIME:
        return
    raise ValueError("Invalid script-path locktime. Use a relative block delay or an absolute block height or timestamp.")


def setup(name):
    """init a new multisig wallet."""
    return {
        "name": name,
        "threshold": None,
        "type": None,
        "cosigners": [],
        "descriptor": None,
    }


def create_wallet(rpc, name, *, holds_key=True, passphrase=None, external_signer=False):
    """Create the local wallet for multisig wallet name.

    A participant that contributes a key needs private keys enabled, both to hold that key and to sign.
    A coordinator that contributes no key passes holds_key=False and gets a watch-only wallet.

    Returns the wallet name, which is local and not part of the setup.
    """
    if passphrase is not None and not holds_key:
        raise ValueError("passphrase only applies to a wallet that holds a key")
    options = {} if passphrase is None else {"passphrase": passphrase}
    if external_signer:
        options["external_signer"] = True
    rpc.createwallet(wallet_name=name, blank=True, disable_private_keys=not holds_key, **options)
    return name


def account_path(chain, account=0):
    coin_type = 0 if chain == "main" else 1
    return f"m/87h/{coin_type}h/{account}h"


def generate_key(rpc, *, account=0, master_xpub=None, derivation=None):
    """Derive a key expression, creating a master key if needed."""
    if master_xpub is None:
        master_xpub = rpc.addhdkey()["xpub"]
    if derivation is None:
        derivation = account_path(rpc.getblockchaininfo()["chain"], account)
    key = rpc.derivehdkey(derivation, hdkey=master_xpub)
    return f"{key['origin']}{key['xpub']}"

def validate_key(rpc, key, *, account=0, derivation=None):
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
    expected = derivation if derivation is not None else account_path(rpc.getblockchaininfo()["chain"], account)
    if path != expected:
        reason = "the wizard uses the BIP 87 path" if derivation is None else "the selected path is"
        raise ValueError(f"Key '{key}' is derived at {path}, but {reason} {expected}")
    xpub_data(canonical)
    return canonical


def add_cosigner(rpc, setup, name, key, *, account=0, derivation=None, external_signer=False, device=None):
    """Record a validated cosigner by name and return any warnings.

    Cosigner names live in the setup. #36126 would let the wallet persist
    labels for master keys it knows.
    """
    canonical = validate_key(rpc, key, account=account, derivation=derivation)
    if external_signer:
        check_external_xpub(canonical)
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

    cosigner = {"name": name, "key": canonical}
    if external_signer:
        cosigner["external_signer"] = True
    if device is not None:
        cosigner["device"] = device
    setup["cosigners"].append(cosigner)
    return warnings

def build_taproot_tree(leaves):
    if not leaves:
        raise ValueError("A Taproot script tree needs at least one leaf.")
    if len(leaves) == 1:
        return leaves[0]
    middle = len(leaves) // 2
    return "{" + build_taproot_tree(leaves[:middle]) + "," + build_taproot_tree(leaves[middle:]) + "}"


def build_descriptor(keys, threshold, address_type, *, key_path_only=False, use_musig=True, script_paths=None):
    """Build the descriptor string, without its checksum."""
    if key_path_only:
        return f"tr(musig({','.join(keys)}){MULTIPATH_SUFFIX})"
    ranged_keys = [f"{key}{MULTIPATH_SUFFIX}" for key in keys]
    if address_type == "bech32":
        # An RPC using CreateMultisigDescriptor() from #36143 could build
        # and checksum this descriptor.
        return f"wsh(sortedmulti({threshold},{','.join(ranged_keys)}))"
    internal = f"musig({','.join(keys)}){MULTIPATH_SUFFIX}" if use_musig else NUMS_H
    if script_paths is None:
        script_paths = [ScriptPath(threshold)]
    branches = [build_script_path(path, ranged_keys) for path in script_paths]
    return f"tr({internal},{build_taproot_tree(branches)})"


def build_script_path(path, keys):
    if path.threshold == 1 or path.use_signer_sets:
        if comb(len(keys), path.threshold) * path.threshold > MAX_FALLBACK_KEY_OCCURRENCES:
            raise ValueError("Too many signer combinations for a single fallback. Use one multisig leaf.")
        signer_sets = combinations(keys, path.threshold)
    else:
        signer_sets = [keys]

    leaves = []
    for signers in signer_sets:
        if len(signers) == 1:
            script = f"pk({signers[0]})"
        else:
            # Miniscript supports multi_a(), while sortedmulti_a() is a
            # standalone Taproot leaf descriptor.
            multisig = "multi_a" if path.lock is not None else "sortedmulti_a"
            script = f"{multisig}({path.threshold},{','.join(signers)})"
        if path.lock is not None:
            script = f"and_v(v:{path.lock}({path.locktime}),{script})"
        leaves.append(script)
    return build_taproot_tree(leaves)


def assemble(rpc, setup, threshold, address_type="bech32", *, key_path_only=False, use_musig=True, script_paths=None):
    """Build the shared descriptor from the collected keys.

    address_type is "bech32" for native SegWit or "bech32m" for Taproot.
    For Taproot, use_musig enables a cooperative key path with all n keys.
    An N-of-N MuSig2 setup can use the key path alone.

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
    if not 1 <= threshold <= n:
        raise ValueError(f"The threshold must be between 1 and {n}, {threshold} was provided")
    if key_path_only and (address_type != "bech32m" or not use_musig or threshold != n):
        raise ValueError("A MuSig2 key-path-only setup requires all participants to sign.")
    if script_paths is not None:
        if address_type != "bech32m" or key_path_only or not script_paths:
            raise ValueError("Script paths require a Taproot policy with at least one leaf.")
        for path in script_paths:
            check_script_path(path, n)
        threshold = script_paths[0].threshold

    descriptor = build_descriptor(
        keys, threshold, address_type, key_path_only=key_path_only, use_musig=use_musig, script_paths=script_paths,
    )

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
    return int(threshold), [strip_multipath_suffix(key) for key in keys]


def strip_multipath_suffix(key):
    if not key.endswith(MULTIPATH_SUFFIX):
        raise ValueError(f"Key '{key}' does not derive over {MULTIPATH_SUFFIX}")
    return key.removesuffix(MULTIPATH_SUFFIX)


def xpub_data(key):
    """Decode a Core-validated extended public key expression."""
    _, _, xpub = split_key_expression(key)
    if not xpub.startswith(("xpub", "tpub")) or "/" in xpub:
        raise ValueError("Provide the extended public key at the selected derivation path.")
    # base58_to_byte strips the first of the four extended-key version bytes.
    data, _ = base58_to_byte(xpub)
    return data


def taproot_leaves(tree):
    if tree.startswith("{"):
        left, right = split_descriptor_args(tree[1:-1])
        yield from taproot_leaves(left)
        yield from taproot_leaves(right)
    else:
        yield tree


def parse_script_path(leaf):
    args = descriptor_args(leaf, "and_v")
    lock_type = None
    locktime = 0
    if args is not None:
        if len(args) != 2 or not (lock := re.fullmatch(r"v:(older|after)\(([0-9]+)\)", args[0])):
            raise ValueError("Expected a single relative or absolute locktime in the Taproot leaf")
        lock_type, locktime = lock[1], int(lock[2])
        leaf = args[1]

    single_key = descriptor_args(leaf, "pk")
    if single_key is not None:
        (key,) = single_key
        threshold, keys = 1, [strip_multipath_suffix(key)]
    else:
        threshold, keys = parse_multi(leaf, "multi_a" if lock_type is not None else "sortedmulti_a")
    path = ScriptPath(threshold, lock_type, locktime)
    check_script_path(path, len(keys))
    return path, keys


def parse_taproot_paths(tree):
    """Combine all-signature leaves with the same conditions into a signer-set policy."""
    paths = []
    grouped = {}
    for leaf in taproot_leaves(tree):
        path, keys = parse_script_path(leaf)
        if path.threshold == len(keys):
            if path not in grouped:
                grouped[path] = []
                paths.append((path, grouped[path]))
            grouped[path].append(keys)
        else:
            paths.append((path, [keys]))

    for path, signer_sets in paths:
        keys = list(dict.fromkeys(key for signers in signer_sets for key in signers))
        if any(len(set(signers)) != len(signers) for signers in signer_sets):
            raise ValueError("A Taproot script leaf must use distinct signer keys.")
        if len(signer_sets) > 1:
            # With unique, equally sized sets, matching the combination count
            # proves that every signer set is present without enumerating them.
            unique_sets = {frozenset(signers) for signers in signer_sets}
            if len(unique_sets) != len(signer_sets) or len(unique_sets) != comb(len(keys), path.threshold):
                raise ValueError("Split Taproot fallbacks must include every signer combination exactly once.")
            path = replace(path, use_signer_sets=True)
        yield path, keys


def analyze_descriptor(rpc, descriptor):
    """Extract the spending policy from a shared native SegWit or Taproot descriptor.

    Each Taproot fallback must cover the same set of signers, possibly split
    across several leaves. The internal key must aggregate those keys or be
    the NUMS point. A MuSig2 descriptor may also use the key path alone.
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
        return {"address_type": "bech32", "threshold": threshold, "keys": keys, "key_path": None,
                "script_paths": [], "descriptor": body}

    tree = descriptor_args(body, "tr")
    if tree is None:
        raise ValueError("Not a wsh() or tr() descriptor")
    internal = tree[0]
    participants = None
    if internal.endswith(MULTIPATH_SUFFIX):
        participants = descriptor_args(internal.removesuffix(MULTIPATH_SUFFIX), "musig")
    if participants is not None and len({xpub_data(key)[-32:] for key in participants}) != len(participants):
        raise ValueError("Every MuSig2 participant must have a distinct key.")
    if len(tree) == 1:
        if participants is None or len(participants) < 2:
            raise ValueError("Expected a ranged MuSig2 key path with at least two keys.")
        return {
            "address_type": "bech32m",
            "threshold": len(participants),
            "keys": participants,
            "key_path": KEY_PATH_MUSIG,
            "script_paths": [],
            "descriptor": body,
        }
    if len(tree) != 2:
        raise ValueError("Expected a Taproot key and a script tree")
    script_paths, path_keys = zip(*parse_taproot_paths(tree[1]))
    keys = path_keys[0]
    if any(sorted(other) != sorted(keys) for other in path_keys[1:]):
        raise ValueError("Every Taproot script path must use the same signer keys.")
    if len(keys) < 2:
        raise ValueError("A multisig requires at least 2 keys")
    if participants is not None and sorted(participants) == sorted(keys):
        # MuSigPubkeyProvider sorts the participants before aggregating them
        # (BIP 390), so the order they are written in does not matter.
        key_path = KEY_PATH_MUSIG
    elif internal in (NUMS_H, NUMS_H_XPUB):
        key_path = KEY_PATH_NUMS
    else:
        raise ValueError("Taproot key path is neither musig() of exactly the keys in the leaf nor the NUMS point, so it may be spendable on its own")
    return {"address_type": "bech32m", "threshold": script_paths[0].threshold, "keys": keys, "key_path": key_path,
            "script_paths": list(script_paths), "descriptor": body}


def unused_hdkeys(rpc):
    return [hdkey["xpub"] for hdkey in rpc.gethdkeys()
            if any(desc["desc"].startswith("unused(") for desc in hdkey["descriptors"])]


def find_own_key(rpc, keys, *, master_xpub=None, private=False):
    """Find matching key expressions, using the wallet's unused keys by default."""
    found = []
    masters = unused_hdkeys(rpc) if master_xpub is None else [master_xpub]
    for master in masters:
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


def verify(rpc, setup, *, master_xpub=None, owned_keys=None):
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
    if owned_keys is None:
        owned_keys = {own["key"] for own in find_own_key(rpc, policy["keys"], master_xpub=master_xpub)}
    ours = owned_keys.intersection(policy["keys"])
    names = {cosigner["key"]: cosigner.get("device", cosigner["name"]) for cosigner in setup["cosigners"]}
    receive, _change = rpc.deriveaddresses(setup["descriptor"], 0)

    return {
        "name": setup["name"],
        "type": policy["address_type"],
        "threshold": policy["threshold"],
        "cosigners": [{"name": names.get(key), "fingerprint": key[1:9], "yours": key in ours}
                      for key in policy["keys"]],
        "holds_your_key": bool(ours),
        "key_path": policy["key_path"],
        "script_paths": policy["script_paths"],
        "first_address": receive[0],
    }

def import_descriptor(rpc, setup, *, key_source=None, master_xpub=None):
    """Import the shared descriptor into this wallet and return any warnings."""
    info = rpc.getwalletinfo()
    if info.get("unlocked_until") == 0:
        raise ValueError("This wallet is encrypted and locked; unlock it with walletpassphrase")
    source = rpc if key_source is None else key_source
    descriptor = prepare_import(rpc, setup, source if info["private_keys_enabled"] else None, master_xpub)
    return activate_descriptor(rpc, descriptor)


def prepare_import(rpc, setup, key_source, master_xpub, *, signing_key=None):
    """Prepare the private import descriptor before any destination wallet needs to be created."""
    if not setup["descriptor"]:
        raise ValueError("There is no descriptor to import yet")
    policy = analyze_descriptor(rpc, setup["descriptor"])
    ours = []
    if key_source is not None:
        keys = policy["keys"]
        if signing_key is not None:
            keys = [key for key in keys if key == signing_key]
        ours = find_own_key(key_source, keys, master_xpub=master_xpub, private=True)
        if not ours:
            raise ValueError("This wallet holds none of the keys in the descriptor, so it cannot import it; a wallet that only watches the multisig needs disable_private_keys")

    # PR #35377 would let a wallet that already holds the matching key
    # import the public descriptor directly. A fresh copy needs the derived xprv
    # because it does not have the source wallet's master key.
    body = policy["descriptor"]
    for own in ours:
        body = body.replace(own["key"], own["private_key"])
    return descsum_create(body)


def activate_descriptor(rpc, descriptor):
    # The wallet stores the receive and change expansions separately.
    # PR #36444 would let listdescriptors recover the shared multipath descriptor,
    # for example to compare or register the policy with a hardware signer.
    result = rpc.importdescriptors([{
        "desc": descriptor, "active": True, "timestamp": "now", "range": [0, DEFAULT_KEYPOOL_SIZE - 1],
    }])[0]
    if not result["success"]:
        raise ValueError(f"Import failed: {result['error']['message']}")
    return result.get("warnings", [])


class BitcoinCLI:
    """Call Bitcoin Core using bitcoin-cli's configured RPC connection."""

    def __init__(self, command):
        self.command = command

    def wallet(self, name):
        return BitcoinCLI([*self.command, f"-rpcwallet={name}"])

    def __getattr__(self, method):
        def call(*args, **kwargs):
            positional = [value if isinstance(value, str) else json.dumps(value) for value in args]
            named = [f"{name}={value if isinstance(value, str) else json.dumps(value)}"
                     for name, value in kwargs.items()]
            # Pass wallet passphrases and private descriptors over stdin.
            result = subprocess.run(
                [*self.command, "-stdin", f"-named={int(bool(named))}", method],
                input="".join(f"{arg}\n" for arg in positional + named),
                capture_output=True,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(f"{method}: {result.stderr.strip()}")
            return json.loads(result.stdout) if result.stdout.strip() else None
        return call


def ask(prompt, *, secret=False):
    print()
    answer = getpass(prompt) if secret else input(prompt)
    print()
    return answer


def ask_number(prompt, minimum, maximum=None, *, default=None, cancellable=False):
    while True:
        answer = ask(prompt).strip()
        if cancellable and answer.lower() == "c":
            return None
        try:
            number = default if not answer and default is not None else int(answer)
            if number >= minimum and (maximum is None or number <= maximum):
                return number
        except ValueError:
            pass
        if maximum is None:
            print(f"Enter a number of at least {minimum}.")
        else:
            print(f"Enter a number from {minimum} to {maximum}.")


def confirm(prompt, *, default=False):
    choices = "Y/n" if default else "y/N"
    answer = ask(f"{prompt} [{choices}] ").strip().lower()
    return answer in ("y", "yes") if answer else default


def new_wallet_name(rpc):
    while True:
        name = ask("New wallet name: ").strip()
        names = set(rpc.listwallets())
        names.update(wallet["name"] for wallet in rpc.listwalletdir()["wallets"])
        if name and name not in names:
            return name
        print("Enter an unused name for the new wallet.")


def choose_wallet(rpc, *, watch_only=False):
    names = sorted(name for name in rpc.listwallets()
                   if not watch_only or not rpc.wallet(name).getwalletinfo()["private_keys_enabled"])
    print("0. Create a new wallet")
    if names:
        print("\nUse an existing wallet:")
    for number, name in enumerate(names, 1):
        wallet = rpc.wallet(name)
        count = len(wallet.listdescriptors()["descriptors"])
        role = "private keys enabled" if wallet.getwalletinfo()["private_keys_enabled"] else "watch-only"
        print(f"{number}. {name!r} ({count} descriptors, {role})")

    if names:
        choice = ask_number(f"Wallet [0–{len(names)}]: ", 0, len(names))
        if choice:
            return names[choice - 1], True

    return new_wallet_name(rpc), False


def new_wallet_passphrase():
    secret = ask("New wallet passphrase (Enter for no encryption): ", secret=True) or None
    if secret is not None and secret != ask("Repeat wallet passphrase: ", secret=True):
        raise ValueError("The passphrases do not match.")
    return secret


def unlocked_wallet(wallet, passphrase):
    if wallet.getwalletinfo().get("unlocked_until") == 0:
        secret = passphrase if passphrase is not None else ask("Wallet passphrase: ", secret=True)
        return WalletUnlock(wallet, secret, timeout=60)
    return nullcontext()


def copy_source_master(wallet):
    """Select a master key without adding any keys to the source wallet."""
    masters = [key["xpub"] for key in wallet.gethdkeys(active_only=True)
               if key["has_private"] and xpub_data(key["xpub"])[3] == 0]
    if not masters:
        masters = [key for key in unused_hdkeys(wallet) if xpub_data(key)[3] == 0]
    if len(masters) != 1:
        raise ValueError("The source wallet must have one identifiable master private key.")
    return masters[0]


def choose_wallet_type(rpc, name, existing):
    if existing:
        return rpc.wallet(name).getwalletinfo()["private_keys_enabled"]
    print(
        "\n1. Signing wallet\n\n"
        "   Holds one of the multisig private keys and can sign with it.\n"
        "\n2. Watch-only wallet\n\n"
        "   Tracks payments and prepares PSBTs using the public descriptor.\n"
        "   Signatures come from separate wallets or hardware devices.\n"
    )
    return ask_number("New wallet type [1–2]: ", 1, 2) == 1


def create_setup_wallet(rpc, name, created_wallets, *, holds_key, external_signer):
    passphrase = new_wallet_passphrase() if holds_key else None
    create_wallet(rpc, name, holds_key=holds_key, passphrase=passphrase, external_signer=external_signer)
    created_wallets.append(name)
    return rpc.wallet(name), passphrase


def call_hwi(command, *args):
    try:
        result = subprocess.run([*command, *args], capture_output=True, text=True)
    except FileNotFoundError as error:
        raise ValueError("HWI was not found. Use --hwi to select it.") from error
    try:
        response = json.loads(result.stdout)
    except ValueError as error:
        raise RuntimeError(f"HWI did not return JSON. {result.stderr.strip()}") from error
    message = response.get("error") if isinstance(response, dict) else None
    if result.returncode or message:
        raise RuntimeError(f"HWI: {message or result.stderr.strip() or 'command failed'}")
    return response


def prompt_derivation(chain, wallet=None):
    if wallet is not None:
        # Core normalizes the public descriptor to an account xpub with the
        # hardened derivation in its origin. Receive and change share that origin.
        paths = {
            path.replace("h", "'")
            for entry in wallet.listdescriptors()["descriptors"]
            for path in re.findall(r"\[[0-9a-f]{8}((?:/[0-9]+[h']?)+)\][xt]pub", entry["desc"])
        }
        if paths:
            print("Derivation paths in this wallet's descriptors:")
            for path in sorted(paths):
                print(f"  m{path}")
    default = account_path(chain).replace("h", "'")
    return parse_derivation(ask(f"Derivation path [{default}]: ").strip() or default)


def parse_derivation(path):
    derivation = path.replace("'", "h")
    if not re.fullmatch(r"m(?:/(?:0|[1-9][0-9]{0,9})h?){1,255}", derivation):
        raise ValueError("Enter a BIP 32 derivation path starting with m/.")
    steps = derivation.split("/")[1:]
    if not any(step.endswith("h") for step in steps) or any(
        int(step.removesuffix("h")) >= BIP32_HARDENED for step in steps
    ):
        raise ValueError("Use indices below 2^31 and at least one hardened derivation step.")
    return derivation


def select_hardware_wallet(chain, hwi_command):
    while True:
        devices = call_hwi(hwi_command, "--chain", chain, "enumerate")
        if not isinstance(devices, list):
            raise ValueError("HWI did not return a list of hardware wallets.")
        devices = [
            device for device in devices
            if isinstance(device, dict)
            and not device.get("error")
            and isinstance(device.get("fingerprint"), str)
            and re.fullmatch(r"[a-fA-F0-9]{8}", device["fingerprint"])
        ]
        if not devices:
            ask("Connect and unlock your hardware wallets, then press Enter. ")
            continue

        for index, device in enumerate(devices, 1):
            model = device.get("model") or device.get("type") or "Hardware wallet"
            location = f" — {device['path']!r}" if device.get("path") else ""
            print(f"{index}. {model} ({device['fingerprint']}){location}")
        answer = ask(f"Hardware wallet [1–{len(devices)} or R to refresh]: ").strip()
        if answer.lower() == "r":
            continue
        try:
            choice = int(answer)
        except ValueError:
            pass
        else:
            if 1 <= choice <= len(devices):
                device = devices[choice - 1]
                break
        print(f"Enter a number from 1 to {len(devices)}, or R to refresh.")

    fingerprint = device["fingerprint"]
    model = device.get("model") or device.get("type") or "Hardware wallet"
    # HWI's fingerprint selector returns the first matching device. Use its
    # type and path when available to address the chosen device directly.
    if device.get("type") and device.get("path"):
        return fingerprint, model, ["--device-type", device["type"], "--device-path", device["path"]]
    if sum(other["fingerprint"].lower() == fingerprint.lower() for other in devices) > 1:
        raise ValueError("Disconnect the other hardware wallet with this fingerprint.")
    return fingerprint, model, ["--fingerprint", fingerprint]


def read_hardware_key(chain, hwi_command):
    # The external-signer derivation work tracked in #35645 could let
    # the wizard fetch the device's account xpub through Core RPC.
    fingerprint, model, selector = select_hardware_wallet(chain, hwi_command)
    derivation = prompt_derivation(chain)
    response = call_hwi(hwi_command, *selector, "--chain", chain, "getxpub", derivation)
    xpub = response.get("xpub") if isinstance(response, dict) else None
    if not isinstance(xpub, str) or not xpub:
        raise ValueError("HWI did not return an xpub for that derivation path.")
    return f"[{fingerprint.lower()}{derivation[1:]}]{xpub}", derivation, model


def paste_key(chain):
    key = ask("Paste an xpub or [fingerprint/path]xpub: ").strip()
    if key.startswith("["):
        _, path, _ = split_key_expression(key)
        return key, parse_derivation(f"m/{path}")

    derivation = prompt_derivation(chain)
    fingerprint = ask("Master fingerprint (8 hex digits): ").strip()
    if not re.fullmatch(r"[a-fA-F0-9]{8}", fingerprint):
        raise ValueError("Enter the key's 8-digit hexadecimal master fingerprint.")
    return f"[{fingerprint.lower()}{derivation[1:]}]{key}", derivation


def check_external_xpub(key):
    """Check that the exported account xpub matches the origin's depth and last index."""
    _, derivation, _ = split_key_expression(key)
    data = xpub_data(key)
    steps = derivation.split("/")
    step = steps[-1]
    index = int(step.removesuffix("h")) + (BIP32_HARDENED if step.endswith("h") else 0)
    if data[3] != len(steps) or int.from_bytes(data[8:12], "big") != index:
        raise ValueError("The xpub depth or child index does not match the selected derivation path.")


def choose_address_type(chain):
    print("1. Native SegWit\n2. Taproot")
    is_taproot = ask_number("Address type [1–2]: ", 1, 2) == 2
    if not is_taproot:
        return "bech32", False

    print("MuSig2 is N-of-N. All cosigners must sign together through the Taproot key path. "
          "You can add M-of-N script-path fallbacks after collecting keys.")
    print("Warning: Spending with external MuSig2 signers requires additional wallet software. "
          "Bitcoin Core and HWI cannot yet sign that way.")
    if chain == "main":
        print("Try the full workflow on a test network before using it with mainnet funds.")
    return "bech32m", confirm("Use MuSig2?")


def choose_script_path(total, *, first):
    print("Enter C or press Ctrl+C to cancel this fallback.")
    threshold_default = total if first else total - 1
    threshold = ask_number(
        f"Signatures required for the fallback [1–{total}, default {threshold_default}]: ",
        1, total, default=threshold_default, cancellable=True,
    )
    if threshold is None:
        return None
    print("1. Relative block delay (0 for immediate spending)\n"
          "2. Absolute block height\n"
          "3. Absolute time (Unix timestamp in seconds)")
    lock = ask_number("Locktime type [1–3, default 1]: ", 1, 3, default=1, cancellable=True)
    if lock is None:
        return None
    lock_type = "after"
    if lock == 1:
        delay_default = 0 if first else SEQUENCE_LOCKTIME_MASK
        locktime = ask_number(
            f"Relative locktime in blocks [0–{SEQUENCE_LOCKTIME_MASK}, default {delay_default}]: ",
            0, SEQUENCE_LOCKTIME_MASK, default=delay_default, cancellable=True,
        )
        lock_type = "older" if locktime else None
    elif lock == 2:
        locktime = ask_number(
            f"Absolute block height [1–{LOCKTIME_THRESHOLD - 1}]: ",
            1, LOCKTIME_THRESHOLD - 1, cancellable=True,
        )
    else:
        locktime = ask_number(
            f"Absolute Unix timestamp [{LOCKTIME_THRESHOLD}–{MAX_ABSOLUTE_LOCKTIME}]: ",
            LOCKTIME_THRESHOLD, MAX_ABSOLUTE_LOCKTIME, cancellable=True,
        )
    if locktime is None:
        return None

    layout = 1
    if 1 < threshold < total:
        leaves = comb(total, threshold)
        if leaves * threshold > MAX_FALLBACK_KEY_OCCURRENCES:
            print(f"This fallback will use one multisig leaf because splitting it would require {leaves:,} leaves.")
        else:
            print("1. One multisig leaf")
            print(f"2. One leaf per signer set ({leaves} leaves, reveals only the signing keys)")
            layout = ask_number("Fallback layout [1–2, default 1]: ", 1, 2, default=1, cancellable=True)
            if layout is None:
                return None
    return ScriptPath(threshold, lock_type, locktime, use_signer_sets=layout == 2)


def choose_spending_policy(address_type, use_musig, total):
    paths = []
    if not use_musig:
        threshold = ask_number("Number of signatures required: ", 1, total)
        if address_type == "bech32":
            return threshold, False, None
        paths.append(ScriptPath(threshold))

    if total > MAX_KEYS[address_type]:
        print(f"A Taproot script-path fallback supports up to {MAX_KEYS[address_type]} keys.")
    else:
        while confirm("Add another script-path fallback?" if paths else "Add a script-path fallback?"):
            try:
                path = choose_script_path(total, first=not paths)
            except KeyboardInterrupt:
                path = None
                print()
            if path is None:
                print("Fallback cancelled.")
            elif path in paths:
                print("That script path is already present.")
            else:
                paths.append(path)

    if not paths:
        return total, True, None
    return paths[0].threshold, False, paths


def loaded_signing_wallets(rpc, *, exclude=None):
    return [name for name in sorted(rpc.listwallets())
            if name != exclude and rpc.wallet(name).getwalletinfo()["private_keys_enabled"]]


def choose_source_wallet(wallets):
    for index, name in enumerate(wallets, 1):
        print(f"{index}. {name!r}")
    choice = ask_number(f"Source wallet [1–{len(wallets)}]: ", 1, len(wallets))
    return wallets[choice - 1]


def collect_cosigners(rpc, state, holds_key, chain, hwi_command, *, existing, maximum):
    """Collect public keys and reserve a slot for a key derived by Bitcoin Core."""
    local = None
    wallets = loaded_signing_wallets(rpc, exclude=state["name"]) if holds_key else []
    local_label = "Use the selected wallet's key" if existing else "Use the newly created wallet's key"
    for number in count(1):
        if maximum is not None and number > maximum:
            print(f"This address policy supports up to {maximum} signers.")
            break
        needs_wallet_key = holds_key and local is None
        require_wallet_key = needs_wallet_key and number == maximum
        if number > 2 and not confirm("Add another signer?"):
            if not needs_wallet_key:
                break
            print("This signing wallet needs one key from a Bitcoin Core wallet.")
            if not confirm("Add a wallet signing key?"):
                return None, 0
            require_wallet_key = True
        while True:
            print(f"Signer {number} of N")
            print("If this is a cosigner on another node, ask them to choose "
                  "'Obtain key for shared descriptor' and send you their public key expression.")
            sources = []
            if needs_wallet_key:
                sources.append(("local", local_label))
                if wallets:
                    sources.append(("wallet", "Obtain key from existing (loaded) wallet"))
            if not require_wallet_key:
                sources.extend([("hardware", "Read the xpub from a connected hardware wallet"),
                                ("paste", "Paste an xpub")])
            for index, (_, label) in enumerate(sources, 1):
                print(f"{index}. {label}")
            choice = ask_number(f"Key source [1–{len(sources)}]: ", 1, len(sources))
            key_source, _ = sources[choice - 1]
            try:
                if key_source in ("local", "wallet"):
                    source_name = None
                    if key_source == "wallet":
                        source_name = choose_source_wallet(wallets)
                        wallet = rpc.wallet(source_name)
                    else:
                        wallet = rpc.wallet(state["name"]) if existing else None
                    local = (number - 1, prompt_derivation(chain, wallet), source_name)
                    break

                device = None
                if key_source == "hardware":
                    key, derivation, device = read_hardware_key(chain, hwi_command)
                    external = True
                else:
                    key, derivation = paste_key(chain)
                    external = confirm("Use this key with an external signer on this node?")
                warnings = add_cosigner(
                    rpc, state, f"Signer {number}", key, derivation=derivation, external_signer=external, device=device,
                )
                for warning in warnings:
                    print(warning)
            except ValueError as error:
                print(f"Invalid cosigner: {redact_private_keys(error)}")
                continue
            break
    return local, number - 1


def report_created_wallets(created_wallets, *, file=None):
    for name in created_wallets:
        print(f"Wallet {name!r} was created. Select it to resume setup.", file=file)


def run_wizard(rpc, expected_chain, hwi_command, created_wallets):
    try:
        chain = rpc.getblockchaininfo()["chain"]
    except RuntimeError as error:
        raise RuntimeError(
            "Could not query Bitcoin Core. Start your node and make sure RPC access is enabled "
            "(server=1 in bitcoin.conf), then try again.\n"
            f"{error}"
        ) from error
    if expected_chain is not None and expected_chain != chain:
        raise ValueError(f"Connected to {chain}, but {expected_chain} was requested.")
    print(f"Multisig setup on {chain}")
    print("1. Assemble a new descriptor (optionally share it)\n"
          "2. Obtain key for shared descriptor\n"
          "3. Resume with a shared descriptor")
    action = ask_number("Action [1–3]: ", 1, 3)
    if action == 1:
        assemble_setup(rpc, chain, hwi_command, created_wallets)
    elif action == 2:
        obtain_shared_key(rpc, chain, hwi_command, created_wallets)
    else:
        resume_shared_setup(rpc, chain, hwi_command, created_wallets)


def assemble_setup(rpc, chain, hwi_command, created_wallets):
    name, existing = choose_wallet(rpc)
    holds_key = choose_wallet_type(rpc, name, existing)
    state = setup(name)
    address_type, use_musig = choose_address_type(chain)
    local, total = collect_cosigners(
        rpc, state, holds_key, chain, hwi_command, existing=existing, maximum=None if use_musig else MAX_KEYS[address_type],
    )
    if total == 0:
        print("Setup cancelled.")
        return
    if use_musig:
        keys = {xpub_data(cosigner["key"])[-32:] for cosigner in state["cosigners"]}
        if len(keys) != len(state["cosigners"]):
            raise ValueError("Every MuSig2 participant must have a distinct key.")
    threshold, key_path_only, script_paths = choose_spending_policy(address_type, use_musig, total)

    external_signer = any(cosigner.get("external_signer", False) for cosigner in state["cosigners"])
    destination = rpc.wallet(name) if existing else None
    destination_name = name
    derivation = local[1] if local is not None else None
    source_name = local[2] if local is not None else None
    source = rpc.wallet(source_name) if source_name is not None else destination
    source_master = None
    own_key = None
    passphrase = None
    if holds_key:
        if source_name is not None:
            source_master = copy_source_master(source)
        elif existing and external_signer and not source.getwalletinfo()["blank"]:
            print("1. Import into the selected wallet\n2. Copy into a fresh wallet using only the derived private key")
            if ask_number("Import destination [1–2]: ", 1, 2) == 2:
                destination_name = new_wallet_name(rpc)
                destination = None
                source_master = copy_source_master(source)

        if source is None:
            # Core needs a wallet to generate and retain the new master key.
            if not confirm(f"Create wallet {name!r} now to generate its signing key?"):
                print("Setup cancelled.")
                return
            destination, passphrase = create_setup_wallet(
                rpc, name, created_wallets, holds_key=True, external_signer=external_signer,
            )
            source = destination
        elif source.getwalletinfo().get("unlocked_until") == 0:
            passphrase = ask("Signing wallet passphrase: ", secret=True)

        with unlocked_wallet(source, passphrase):
            master_keys = [source_master] if source_master is not None else unused_hdkeys(source)
            if len(master_keys) > 1:
                raise ValueError("The wallet has multiple unused keys. Choose a new wallet for this setup.")
            own_key = generate_key(source, master_xpub=master_keys[0] if master_keys else None, derivation=derivation)
        index, _, _ = local
        for warning in add_cosigner(rpc, state, f"Signer {index + 1}", own_key, derivation=derivation):
            print(warning)
        state["cosigners"].insert(index, state["cosigners"].pop())

    assemble(
        rpc, state, threshold, address_type, use_musig=use_musig, key_path_only=key_path_only, script_paths=script_paths,
    )
    viewed = review_and_import(
        rpc, state, destination_name, destination, created_wallets, source=source if holds_key else None,
        source_master=source_master, own_key=own_key, passphrase=passphrase, external_signer=external_signer,
    )

    try:
        share = confirm("Share the public descriptor with your cosigners?")
    except (EOFError, KeyboardInterrupt):
        return
    if share:
        print("Copy this public descriptor, including the checksum, to your cosigners. "
              "They can paste it into their waiting wizard or choose 'Resume with a shared descriptor'. "
              "Compare the first receive address with theirs.")
        if not viewed:
            print(state["descriptor"])


def read_shared_descriptor(rpc):
    descriptor = ask("Paste the shared public descriptor with checksum: ").strip()
    if "#" not in descriptor:
        raise ValueError("Paste the full descriptor including its checksum.")
    if rpc.getdescriptorinfo(descriptor)["hasprivatekeys"]:
        raise ValueError("A shared descriptor must contain public keys only.")
    return descriptor


def obtain_shared_key(rpc, chain, hwi_command, created_wallets):
    wallets = loaded_signing_wallets(rpc)
    choices = [("new", "Create a new signing wallet")]
    if wallets:
        choices.append(("wallet", "Obtain key from existing (loaded) wallet"))
    choices.append(("hardware", "Read the xpub from a connected hardware wallet"))
    for number, (_, label) in enumerate(choices, 1):
        print(f"{number}. {label}")
    choice = ask_number(f"Key source [1–{len(choices)}]: ", 1, len(choices))
    source_type, _ = choices[choice - 1]
    external_signer = source_type == "hardware"
    wallet = None
    master = None
    passphrase = None
    if external_signer:
        own_key, derivation, device = read_hardware_key(chain, hwi_command)
        own_key = validate_key(rpc, own_key, derivation=derivation)
        check_external_xpub(own_key)
    else:
        if source_type == "new":
            name = new_wallet_name(rpc)
            derivation = prompt_derivation(chain)
            if not confirm(f"Create wallet {name!r} now to generate its signing key?"):
                print("Setup cancelled.")
                return
            wallet, passphrase = create_setup_wallet(rpc, name, created_wallets, holds_key=True, external_signer=False)
        else:
            name = choose_source_wallet(wallets)
            wallet = rpc.wallet(name)
            derivation = prompt_derivation(chain, wallet)
            if wallet.listdescriptors()["descriptors"]:
                master = copy_source_master(wallet)
            if wallet.getwalletinfo().get("unlocked_until") == 0:
                passphrase = ask("Signing wallet passphrase: ", secret=True)
        with unlocked_wallet(wallet, passphrase):
            own_key = generate_key(wallet, master_xpub=master, derivation=derivation)

    print(f"Give this public key expression to your multisig coordinator or counterparty:\n{own_key}")
    print("1. Wait for the shared descriptor\n2. Exit and resume later")
    if ask_number("Next step [1–2]: ", 1, 2) == 2:
        print("When you have the descriptor, rerun the wizard and choose 'Resume with a shared descriptor'.")
        if wallet is not None:
            print(f"Make sure wallet {name!r} is loaded, then select it.")
        else:
            print("Use the same hardware wallet and derivation path when you resume.")
        return

    descriptor = read_shared_descriptor(rpc)
    destination = wallet
    if external_signer:
        print("Choose a watch-only wallet to hold the descriptor for your hardware signer.")
        name, existing = choose_wallet(rpc, watch_only=True)
        destination = rpc.wallet(name) if existing else None
    state = setup(name)
    state["descriptor"] = descriptor
    if external_signer:
        state["cosigners"].append({"key": own_key, "name": device})
    review_and_import(
        rpc, state, name, destination, created_wallets, source=wallet, source_master=master,
        own_key=own_key, passphrase=passphrase, external_signer=external_signer,
    )


def match_shared_wallet_key(wallet, descriptor):
    """Find a descriptor key derived from an active or unused wallet master."""
    policy = analyze_descriptor(wallet, descriptor)
    keys_by_fingerprint = {}
    for key in policy["keys"]:
        fingerprint, path, _ = split_key_expression(key)
        if fingerprint is not None and any(step.endswith("h") for step in path.split("/")):
            keys_by_fingerprint.setdefault(fingerprint, []).append(key)

    matches = []
    for entry in wallet.gethdkeys():
        usable = any(desc["active"] or desc["desc"].startswith("unused(") for desc in entry["descriptors"])
        if not entry["has_private"] or not usable:
            continue
        master = entry["xpub"]
        data = xpub_data(master)
        if data[3] != 0:
            continue
        fingerprint = hash160(data[-33:])[:4].hex()
        keys = keys_by_fingerprint.get(fingerprint, [])
        matches.extend((master, match["key"]) for match in find_own_key(wallet, keys, master_xpub=master))

    if not matches:
        raise ValueError("This descriptor does not include a key from the selected wallet. "
                         "Load and select the wallet that supplied your public key.")
    if len(matches) == 1:
        return matches[0]
    print("The descriptor contains several keys from this wallet.")
    for number, (_, key) in enumerate(matches, 1):
        print(f"{number}. {key}")
    choice = ask_number(f"Signing key [1–{len(matches)}]: ", 1, len(matches))
    return matches[choice - 1]


def resume_shared_setup(rpc, chain, hwi_command, created_wallets):
    print("Select the wallet that supplied your key, or use a watch-only wallet for an external signer. "
          "A new wallet created here will be watch-only.")
    name, existing = choose_wallet(rpc)
    destination = rpc.wallet(name) if existing else None
    state = setup(name)
    state["descriptor"] = read_shared_descriptor(rpc)

    source = None
    master = None
    own_key = None
    passphrase = None
    external_signer = False
    if destination is not None and destination.getwalletinfo()["private_keys_enabled"]:
        source = destination
        if source.getwalletinfo().get("unlocked_until") == 0:
            passphrase = ask("Signing wallet passphrase: ", secret=True)
        with unlocked_wallet(source, passphrase):
            master, own_key = match_shared_wallet_key(source, state["descriptor"])
    else:
        external_signer = confirm("Use a connected hardware wallet for this descriptor?")
        if external_signer:
            own_key, derivation, device = read_hardware_key(chain, hwi_command)
            own_key = validate_key(rpc, own_key, derivation=derivation)
            check_external_xpub(own_key)
            state["cosigners"].append({"key": own_key, "name": device})

    review_and_import(
        rpc, state, name, destination, created_wallets, source=source, source_master=master,
        own_key=own_key, passphrase=passphrase, external_signer=external_signer,
    )


def describe_locktime(path):
    if path.lock is None:
        return "without a timelock"
    if path.lock == "older":
        return f"after a relative delay of {path.locktime} blocks"
    if path.locktime < LOCKTIME_THRESHOLD:
        return f"after block height {path.locktime}"
    timestamp = datetime.fromtimestamp(path.locktime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"once the chain's median time passes {timestamp} (Unix timestamp {path.locktime})"


def review_and_import(rpc, state, destination_name, destination, created_wallets, *,
                      source=None, source_master=None, own_key=None, passphrase=None, external_signer=False):
    summary = verify(rpc, state, owned_keys={own_key} if own_key is not None else set())
    if own_key is not None and not summary["holds_your_key"]:
        raise ValueError("This descriptor does not include the public key you obtained.")

    address_type = "Native SegWit" if summary["type"] == "bech32" else "Taproot"
    count = len(summary["cosigners"])
    threshold = summary["threshold"]
    uses_musig = summary["key_path"] == KEY_PATH_MUSIG
    paths = summary["script_paths"]
    if uses_musig:
        print(f"{count}-of-{count} Taproot MuSig2")
    else:
        print(f"{threshold}-of-{count} {address_type}")
        if summary["key_path"] == KEY_PATH_NUMS:
            print("Taproot spending requires a multisig script path.")
    timelocked = any(path.lock is not None for path in paths)
    if uses_musig or len(paths) > 1 or timelocked:
        label = "Script-path fallback" if uses_musig else "Script path"
        for number, path in enumerate(paths, 1):
            print(f"{label} {number} requires {path.threshold} of {count} signatures {describe_locktime(path)}.")
            if path.use_signer_sets:
                print(f"  {comb(count, path.threshold)} leaves, one per signer set.")
    if timelocked:
        print("The Bitcoin Core GUI cannot spend through timelocked script paths. "
              "Use RPCs or compatible external wallet software.")
    for cosigner in summary["cosigners"]:
        label = f"{cosigner['name']} " if cosigner["name"] else ""
        own = " (your signing key)" if cosigner["yours"] else ""
        print(f"  {label}{cosigner['fingerprint']}{own}")
    print(f"\nFirst receive address: {summary['first_address']}")
    print("For supported hardware-wallet policies, use the walletdisplayaddress RPC or the "
          "Bitcoin Core GUI's Verify button in the receive address dialog.")
    if summary["type"] == "bech32m":
        # The multisig address display and policy registration work is tracked in #35645.
        feature = "Taproot MuSig2" if summary["key_path"] == KEY_PATH_MUSIG else "Taproot script-path multisig"
        print(f"Warning: Bitcoin Core and HWI do not yet support on-device address verification for {feature}.")

    if destination is None and source is not None:
        _, path, _ = split_key_expression(own_key)
        display_path = f"m/{path}".replace("h", "'")
        print(f"\nThe fresh wallet {destination_name!r} will contain only the signing key derived at {display_path}.")
    elif destination is not None:
        prefixes = ("wsh(", "wpkh(") if summary["type"] == "bech32" else ("tr(", "rawtr(")
        if any(desc["active"] and desc["desc"].startswith(prefixes) for desc in destination.listdescriptors()["descriptors"]):
            print(f"\nImporting will set the active {address_type} descriptors for new receive and change addresses.")
    signer_enabled = destination is not None and destination.getwalletinfo()["external_signer"]
    enable_signer = destination is not None and external_signer and not signer_enabled
    if enable_signer:
        print("Importing will also enable external signing for this wallet.")
    if (external_signer or signer_enabled) and summary["key_path"] == KEY_PATH_MUSIG:
        # External MuSig2 signing is being developed in Sjors/bitcoin#91
        # and bitcoin-core/HWI#794.
        print("\nWarning: Bitcoin Core and HWI cannot yet spend through the MuSig2 key path with external signers.")

    viewed = confirm("View the public descriptor?", default=True)
    if viewed:
        print(state["descriptor"])
    if confirm("Import the descriptor?"):
        unlock_source = unlocked_wallet(source, passphrase) if source is not None else nullcontext()
        with unlock_source:
            private_descriptor = prepare_import(
                rpc, state, source, source_master, signing_key=own_key,
            )
        if destination is None:
            destination, destination_passphrase = create_setup_wallet(
                rpc, destination_name, created_wallets, holds_key=source is not None, external_signer=external_signer,
            )
        else:
            destination_passphrase = passphrase if source is destination else None
        with unlocked_wallet(destination, destination_passphrase):
            warnings = activate_descriptor(destination, private_descriptor)
        for warning in dict.fromkeys(warnings):
            if warning.startswith("Not all private keys provided."):
                print("The following warning is expected because the other signers keep their private keys.")
            print(redact_private_keys(warning))
        if enable_signer:
            try:
                destination.setwalletflag("external_signer", True)
            except RuntimeError as error:
                raise RuntimeError(f"The descriptor was imported, but enabling external signing failed. {error}") from error
        print(f"Imported the descriptor into wallet {destination_name!r}.")
        if external_signer or signer_enabled:
            print("Before receiving funds, verify receive addresses on your hardware wallet "
                  "using software that supports this policy.")
    else:
        print("Import skipped.")
        report_created_wallets(created_wallets)
    return viewed


def redact_private_keys(message):
    return re.sub(r"(?:xprv|tprv)[1-9A-HJ-NP-Za-km-z]+", "[private key]", str(message))


def main():
    parser = argparse.ArgumentParser(description="Interactively assemble, verify, and import a multisig wallet descriptor.")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="path to bitcoin-cli (default: bitcoin-cli on PATH)")
    parser.add_argument("--hwi", default="hwi", type=shlex.split, help="HWI command for reading a connected wallet (default: hwi on PATH)")
    parser.add_argument("--chain", choices=("main", "test", "testnet4", "signet", "regtest"), help="Bitcoin Core network")
    parser.add_argument("--datadir", help="Bitcoin Core data directory")
    parser.add_argument("--conf", help="Bitcoin Core configuration file")
    args = parser.parse_args()
    command = [args.bitcoin_cli]
    if args.chain is not None:
        # An explicit chain also overrides legacy chain flags in bitcoin.conf.
        command.extend(["-regtest=0", "-signet=0", "-testnet=0", "-testnet4=0", f"-chain={args.chain}"])
    for option in ("datadir", "conf"):
        value = getattr(args, option)
        if value is not None:
            command.append(f"-{option}={value}")

    created_wallets = []
    try:
        run_wizard(BitcoinCLI(command), args.chain, args.hwi, created_wallets)
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled.", file=sys.stderr)
        report_created_wallets(created_wallets, file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Error: {redact_private_keys(error)}", file=sys.stderr)
        report_created_wallets(created_wallets, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
