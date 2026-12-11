#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the multisig setup wizard in contrib/multisig-setup.py."""

import importlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
from time import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.descriptors import descsum_create, split_key_expression
from test_framework.util import (
    assert_equal,
    assert_not_equal,
    assert_raises_message,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import WalletUnlock


class MultisigWizardTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-deprecatedrpc=encryptwallet"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        contrib_dir = os.path.join(self.config["environment"]["SRCDIR"], "contrib")
        sys.path.insert(0, contrib_dir)
        self.wizard = importlib.import_module("multisig-setup")
        self.node = self.nodes[0]
        self.cosigners = 0

        self.test_create_participant()
        self.test_create_coordinator()
        self.test_create_encrypted()
        self.test_generate_key()
        self.test_generate_key_encrypted()
        self.test_validate_key()
        self.test_add_cosigner()
        self.test_assemble()
        self.test_analyze_descriptor()
        self.test_verify()
        self.test_import()
        self.test_import_second_multisig()
        if self.is_cli_compiled():
            self.test_cli_wallet_source()
            self.test_cli_creation_cancellation()
            self.test_cli_sharing()
            self.test_cli_timelocked_fallbacks()
            self.test_cli_signer_set_fallbacks()
            if self.is_external_signer_compiled():
                self.test_external_musig_cli()

    def test_create_participant(self):
        self.log.info("Creating blank participant wallet with private keys")
        setup = self.wizard.setup("Family Vault")
        assert_equal(setup["cosigners"], [])
        name = self.wizard.create_wallet(self.node, setup["name"])
        assert_equal(name, "Family Vault")

        wallet = self.node.get_wallet_rpc(name)
        info = wallet.getwalletinfo()
        assert_equal(info["private_keys_enabled"], True)
        assert_equal(info["blank"], True)
        assert "unlocked_until" not in info
        assert_equal(wallet.listdescriptors()["descriptors"], [])

    def test_create_coordinator(self):
        self.log.info("creating watch-only wallet for coordinator")
        name = self.wizard.create_wallet(self.node, "Coordinator", holds_key=False)
        info = self.node.get_wallet_rpc(name).getwalletinfo()
        assert_equal(info["private_keys_enabled"], False)
        assert_equal(info["blank"], True)
        assert_raises_message(ValueError, "only applies to a wallet that holds a key",
                              self.wizard.create_wallet, self.node, "Coordinator 2",
                              holds_key=False, passphrase="secret")

    def test_create_encrypted(self):
        self.log.info("Encrypting wallet")
        name = self.wizard.create_wallet(self.node, "Encrypted Vault", passphrase="secret")
        info = self.node.get_wallet_rpc(name).getwalletinfo()
        assert_equal(info["unlocked_until"], 0)

    def test_generate_key(self):
        keys = []
        for name in ["Alice", "Bob"]:
            wallet = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, name))
            key = self.wizard.generate_key(wallet)
            keys.append(key)

            master_xpub = wallet.gethdkeys()[0]["xpub"]
            expected = wallet.derivehdkey("m/87h/1h/0h", hdkey=master_xpub)
            assert_equal(key, f"{expected['origin']}{expected['xpub']}")
            assert key.startswith("[")
            assert "/87h/1h/0h]" in key

            descriptors = wallet.listdescriptors()["descriptors"]
            assert_equal(len(descriptors), 1)
            assert descriptors[0]["desc"].startswith(f"unused({master_xpub})")
            assert_equal(descriptors[0]["active"], False)

        assert_not_equal(keys[0], keys[1])

        self.keys = keys

    def test_generate_key_encrypted(self):
        wallet = self.node.get_wallet_rpc(
            self.wizard.create_wallet(self.node, "Carol", passphrase="secret"))
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", self.wizard.generate_key, wallet)
        with WalletUnlock(wallet, "secret"):
            key = self.wizard.generate_key(wallet)
        assert "/87h/1h/0h]" in key

    def test_validate_key(self):
        wallet = self.node.get_wallet_rpc("Alice")
        key = self.keys[0]
        assert_equal(self.wizard.validate_key(wallet, key), key)

        origin, xpub = key.split("]")
        assert_equal(self.wizard.validate_key(wallet, f"{origin.replace('h', chr(39))}]{xpub}"), key)

        for bad in [key.replace("tpub", "tpuB"), key.replace("[", "").replace("]", "")]:
            assert_raises_message(ValueError, "Invalid key", self.wizard.validate_key, wallet, bad)

        assert_raises_message(ValueError, "must include key origin information", self.wizard.validate_key, wallet, key[key.index("]") + 1:])
        assert_raises_message(ValueError, "must not specify a derivation path", self.wizard.validate_key, wallet, f"{key}/0")
        assert_raises_message(ValueError, "must not specify a multipath derivation", self.wizard.validate_key, wallet, f"{key}/<0;1>/*")

        master_xprv = wallet.gethdkeys(private=True)[0]["xprv"]
        origin = key[:key.index("]") + 1]
        assert_raises_message(ValueError, "contains private key", self.wizard.validate_key, wallet, f"{origin}{master_xprv}")

        mainnet_xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        assert_raises_message(ValueError, "Invalid key", self.wizard.validate_key, wallet, f"{origin}{mainnet_xpub}")

        master_xpub = wallet.gethdkeys()[0]["xpub"]
        other = wallet.derivehdkey("m/48h/1h/0h/2h", hdkey=master_xpub)
        assert_raises_message(ValueError, "the wizard uses the BIP 87 path", self.wizard.validate_key, wallet, f"{other['origin']}{other['xpub']}")

    def test_add_cosigner(self):
        wallet = self.node.get_wallet_rpc("Alice")
        setup = self.wizard.setup("Family Vault")

        assert_equal(self.wizard.add_cosigner(wallet, setup, "Alice", self.keys[0]), [])
        assert_equal(self.wizard.add_cosigner(wallet, setup, "Bob", self.keys[1]), [])
        assert_equal(setup["cosigners"], [{"name": "Alice", "key": self.keys[0]}, {"name": "Bob", "key": self.keys[1]}])

        # Raise if duplicate keys or cosigner names exist
        assert_raises_message(ValueError, "Duplicate key", self.wizard.add_cosigner, wallet, setup, "Carol", self.keys[0])
        origin, xpub = self.keys[0].split("]")
        assert_raises_message(ValueError, "Duplicate key", self.wizard.add_cosigner, wallet, setup, "Carol", f"{origin.replace('h', chr(39))}]{xpub}")
        assert_raises_message(ValueError, "already a cosigner called Bob", self.wizard.add_cosigner, wallet, setup, "Bob", self.keys[1])

        # Warn if multiple keys have same fingerprint.
        master_xpub = wallet.gethdkeys()[0]["xpub"]
        second = wallet.derivehdkey("m/87h/1h/1h", hdkey=master_xpub)
        warnings = self.wizard.add_cosigner(wallet, setup, "Alice spare", f"{second['origin']}{second['xpub']}", account=1)
        assert_equal(len(warnings), 1)
        assert "same fingerprint as Alice" in warnings[0]
        assert_equal(len(setup["cosigners"]), 3)

    def setup_cosigners(self, wallet, count=3):
        """Build a setup whose cosigners each have a key from their own wallet."""
        setup = self.wizard.setup("Family Vault")
        for _ in range(count):
            self.cosigners += 1
            name = f"Cosigner {self.cosigners}"
            cosigner_wallet = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, name))
            self.wizard.add_cosigner(wallet, setup, name, self.wizard.generate_key(cosigner_wallet))
        return setup

    def test_assemble(self):
        wallet = self.node.get_wallet_rpc("Alice")
        setup = self.setup_cosigners(wallet)
        keys = [cosigner["key"] for cosigner in setup["cosigners"]]

        # Assembling WSH descriptor
        descriptor = self.wizard.assemble(wallet, setup, threshold=2)
        paths = ",".join(f"{key}/<0;1>/*" for key in keys)
        expected = f"wsh(sortedmulti(2,{paths}))"
        assert_equal(descriptor, f"{expected}#{wallet.getdescriptorinfo(expected)['checksum']}")
        assert_equal(setup["threshold"], 2)
        assert_equal(setup["type"], "bech32")

        info = wallet.getdescriptorinfo(descriptor)
        assert_equal(info["isrange"], True)
        assert_equal(info["hasprivatekeys"], False)
        assert_equal(len(info["multipath_expansion"]), 2)
        assert "/0/*" in info["multipath_expansion"][0]
        assert "/1/*" in info["multipath_expansion"][1]

        # Assembling TR descriptor
        taproot = self.wizard.assemble(wallet, setup, threshold=2, address_type="bech32m")
        assert taproot.startswith(f"tr(musig({','.join(keys)})/<0;1>/*,")
        assert f"sortedmulti_a(2,{paths})" in taproot
        assert_equal(len(wallet.getdescriptorinfo(taproot)["multipath_expansion"]), 2)

        one_of_three = self.wizard.assemble(wallet, setup, threshold=1, address_type="bech32m")
        assert "multi_a(" not in one_of_three
        for key in keys:
            assert_equal(one_of_three.count(f"pk({key}/<0;1>/*)"), 1)
        policy = self.wizard.analyze_descriptor(wallet, one_of_three)
        assert_equal(policy["keys"], keys)
        assert policy["script_paths"][0].use_signer_sets

        for threshold in [1, len(keys)]:
            assert self.wizard.assemble(wallet, setup, threshold)

        # policy checks
        assert_raises_message(ValueError, "Unsupported address type", self.wizard.assemble, wallet, setup, threshold=2, address_type="p2sh-segwit")
        for threshold in [0, len(keys) + 1]:
            assert_raises_message(ValueError, "The threshold must be between", self.wizard.assemble, wallet, setup, threshold)
        too_few = self.setup_cosigners(wallet, count=1)
        assert_raises_message(ValueError, "at least 2 keys", self.wizard.assemble, wallet, too_few, threshold=1)

    def test_analyze_descriptor(self):
        wallet = self.node.get_wallet_rpc("Alice")
        setup = self.setup_cosigners(wallet)
        keys = [cosigner["key"] for cosigner in setup["cosigners"]]
        suffix = self.wizard.MULTIPATH_SUFFIX
        paths = ",".join(f"{key}{suffix}" for key in keys)
        taproot = self.wizard.assemble(wallet, setup, threshold=2, address_type="bech32m")
        nums = f"tr({self.wizard.NUMS_H},sortedmulti_a(2,{paths}))"

        assert_equal(self.wizard.analyze_descriptor(wallet, nums)["key_path"], self.wizard.KEY_PATH_NUMS)

        # Warns when keypath does not have a valid NUMS nor is a K of K musig
        outsider = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, "Outsider"))
        stranger = self.wizard.generate_key(outsider)
        for key_path in [f"{stranger}{suffix}",
                         f"musig({','.join(keys[:2])}){suffix}"]:
            assert_raises_message(ValueError, "may be spendable on its own", self.wizard.analyze_descriptor, wallet, f"tr({key_path},sortedmulti_a(2,{paths}))")

        different_leaf = f"sortedmulti_a(2,{paths.replace(keys[0], stranger)})"
        mismatched_tree = f"tr(musig({','.join(keys)}){suffix},{{sortedmulti_a(2,{paths}),{different_leaf}}})"
        assert_raises_message(ValueError, "Every Taproot script path must use the same signer keys",
                              self.wizard.analyze_descriptor, wallet, mismatched_tree)

        internal = f"musig({','.join(keys)}){suffix}"
        first_pair = f"sortedmulti_a(2,{keys[0]}{suffix},{keys[1]}{suffix})"
        second_pair = f"sortedmulti_a(2,{keys[0]}{suffix},{keys[2]}{suffix})"
        incomplete = f"tr({internal},{{{first_pair},{second_pair}}})"
        assert_raises_message(ValueError, "must include every signer combination exactly once",
                              self.wizard.analyze_descriptor, wallet, incomplete)

        # Descriptors produced before splitting 1-of-N paths are still readable.
        for leaf in [f"sortedmulti_a(1,{paths})", f"and_v(v:older(2),multi_a(1,{paths}))"]:
            policy = self.wizard.analyze_descriptor(wallet, f"tr({internal},{leaf})")
            assert_equal(policy["keys"], keys)
            assert_equal(policy["script_paths"][0].threshold, 1)
            assert not policy["script_paths"][0].use_signer_sets

        # TR descriptors generate same address regardless of key ordering
        reordered = descsum_create(
            f"tr(musig({','.join(reversed(keys))}){suffix},sortedmulti_a(2,{paths}))")
        assert_equal(wallet.deriveaddresses(reordered, 0),
                     wallet.deriveaddresses(taproot, 0))
        assert_equal(self.wizard.analyze_descriptor(wallet, reordered)["key_path"],
                     self.wizard.KEY_PATH_MUSIG)

        # Invalid multisig descriptors
        for bad, expected in [
                (f"wpkh({keys[0]}{suffix})", "Not a wsh() or tr() descriptor"),
                (f"wsh(multi(2,{paths}))", "Expected sortedmulti(...)"),
                (f"tr(musig({','.join(keys)}){suffix},{{sortedmulti_a(2,{paths}),pk({keys[0]}{suffix})}})", "Every Taproot script path must use the same signer keys"),
                (f"wsh(sortedmulti(2,{paths.replace('<0;1>', '0')}))", "does not expand to a receive and a change path")]:
            assert_raises_message(ValueError, expected, self.wizard.analyze_descriptor, wallet, bad)

        assert_raises_message(ValueError, "no descriptor to verify",
                              self.wizard.verify, wallet, self.wizard.setup("Empty"))

    def test_verify(self):
        wallet = self.node.get_wallet_rpc("Alice")
        setup = self.setup_cosigners(wallet)
        descriptor = self.wizard.assemble(wallet, setup, threshold=2)
        keys = [cosigner["key"] for cosigner in setup["cosigners"]]

        summary = self.wizard.verify(wallet, setup)
        assert_equal(summary["threshold"], 2)
        assert_equal(summary["type"], "bech32")
        assert_equal(summary["key_path"], None)
        assert_equal([cosigner["fingerprint"] for cosigner in summary["cosigners"]],
                     [key[1:9] for key in keys])

        receive, change = wallet.deriveaddresses(descriptor, 0)
        assert_equal(summary["first_address"], receive[0])
        assert_not_equal(summary["first_address"], change[0])

        for cosigner in setup["cosigners"]:
            cosigner_summary = self.wizard.verify(self.node.get_wallet_rpc(cosigner["name"]), setup)
            yours = [c for c in cosigner_summary["cosigners"] if c["yours"]]
            assert_equal([c["name"] for c in yours], [cosigner["name"]])

        coordinator_summary = self.wizard.verify(self.node.get_wallet_rpc("Coordinator"), setup)
        assert_equal(coordinator_summary["holds_your_key"], False)
        assert not any(c["yours"] for c in coordinator_summary["cosigners"])

        received = self.wizard.setup("Family Vault")
        received["descriptor"] = descriptor
        bob = self.node.get_wallet_rpc(setup["cosigners"][1]["name"])
        bare = self.wizard.verify(bob, received)
        assert_equal(bare["threshold"], 2)
        assert_equal(bare["holds_your_key"], True)
        assert_equal(bare["cosigners"][1], {"name": None, "fingerprint": keys[1][1:9], "yours": True})

        taproot = dict(setup)
        self.wizard.assemble(wallet, taproot, threshold=2, address_type="bech32m")
        assert_equal(self.wizard.verify(wallet, taproot)["key_path"], self.wizard.KEY_PATH_MUSIG)

    def test_import(self):
        wallet = self.node.get_wallet_rpc("Alice")
        setup = self.setup_cosigners(wallet)
        descriptor = self.wizard.assemble(wallet, setup, threshold=2)
        first_address = self.wizard.verify(wallet, setup)["first_address"]

        participant = self.node.get_wallet_rpc(setup["cosigners"][0]["name"])
        warnings = self.wizard.import_descriptor(participant, setup)
        # `importdescriptors` warn that other cosigner keys are public
        assert any("Not all private keys provided" in warning for warning in warnings), warnings

        # verify participant address
        receive, change = participant.deriveaddresses(descriptor, 0)
        assert_equal(participant.getnewaddress(address_type="bech32"), receive[0])
        assert_equal(participant.getrawchangeaddress(address_type="bech32"), change[0])

        second, third = (self.node.get_wallet_rpc(c["name"]) for c in setup["cosigners"][1:])

        # A watch-only coordinator imports without private keys
        coordinator = self.node.get_wallet_rpc(
            self.wizard.create_wallet(self.node, "Watcher", holds_key=False))
        warnings = self.wizard.import_descriptor(coordinator, setup)
        assert not any("private keys" in warning for warning in warnings), warnings
        assert_equal(coordinator.getnewaddress(address_type="bech32"), first_address)

        # sanity checks
        outsider = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, "Bystander"))
        self.wizard.generate_key(outsider)
        assert_raises_message(ValueError, "holds none of the keys in the descriptor", self.wizard.import_descriptor, outsider, setup)

        assert_raises_message(ValueError, "no descriptor to import yet", self.wizard.import_descriptor, wallet, self.wizard.setup("Empty"))

        # taproot import
        taproot_setup = self.setup_cosigners(wallet)
        self.wizard.assemble(wallet, taproot_setup, threshold=2, address_type="bech32m")
        expected = self.wizard.verify(wallet, taproot_setup)["first_address"]
        taproot_wallet = self.node.get_wallet_rpc(taproot_setup["cosigners"][0]["name"])
        self.wizard.import_descriptor(taproot_wallet, taproot_setup)
        assert_equal(taproot_wallet.getnewaddress(address_type="bech32m"), expected)

        # Wallet should remain manually managed.
        assert_equal(participant.getwalletinfo()["blank"], True)
        second_address = participant.deriveaddresses(descriptor, [1, 1])[0][0]
        participant.encryptwallet("secret")
        assert_equal(participant.getnewaddress(address_type="bech32"), second_address)

        if self.is_cli_compiled():
            self.test_cli_import(descriptor, first_address)

    def run_cli(self, lines, *args, expected_returncode=0):
        result = subprocess.run(
            [sys.executable, self.wizard.__file__, "--bitcoin-cli", self.binary_paths.bitcoincli,
             "--datadir", str(self.node.datadir_path), "--chain", self.chain, *args],
            input="".join(f"{line}\n" for line in lines),
            text=True,
            capture_output=True,
            start_new_session=True,
        )
        assert result.returncode == expected_returncode, result.stderr
        return result.stderr if expected_returncode else result.stdout

    def test_cli_import(self, descriptor, first_address):
        self.log.info("Importing a watch-only descriptor through the wizard CLI")
        name = "CLI Watcher"
        unloaded = self.node.createwallet("Unloaded CLI Wallet", blank=True)["name"]
        self.node.unloadwallet(unloaded)
        before = self.node.listwalletdir()
        cancelled = self.run_cli(["3", "0", name, descriptor], expected_returncode=1)
        assert_equal(cancelled.strip(), "Setup cancelled.")
        invalid = self.run_cli(["3", "0", name, "invalid"], expected_returncode=1)
        assert_equal(invalid.strip(), "Error: Paste the full descriptor including its checksum.")
        skipped = self.run_cli(["3", "0", "Bob", unloaded, name, descriptor, "n", "n", "n"])
        assert "0. Create a new wallet\n\nUse an existing wallet:\n" in skipped
        assert_equal(skipped.count("Enter an unused name for the new wallet."), 2)
        assert "Import skipped." in skipped
        assert "resume" not in skipped
        assert_equal(self.node.listwalletdir(), before)

        output = self.run_cli(["3", "0", name, descriptor, "n", "n", "y"])
        assert f"First receive address: {first_address}" in output, output
        assert "\n\nAction [1–3]: " in output
        assert descriptor not in output
        watcher = self.node.get_wallet_rpc(name)
        assert_equal(watcher.getwalletinfo()["private_keys_enabled"], False)
        assert_equal(watcher.getnewaddress(address_type="bech32"), first_address)

        existing_choice = str(sorted(self.node.listwallets()).index(name) + 1)
        output = self.run_cli(["3", existing_choice, descriptor, "n", "y", "y"])
        assert f"{name!r} (2 descriptors, watch-only)" in output, output
        assert descriptor in output
        assert f"Imported the descriptor into wallet {name!r}" in output, output
        assert_equal(len(watcher.listdescriptors()["descriptors"]), 2)

    def test_cli_wallet_source(self):
        self.log.info("Use a loaded wallet's derived key in a new Taproot script-path wallet")
        source_name = self.node.createwallet("Taproot source", passphrase="source secret")["name"]
        source_wallet = self.node.get_wallet_rpc(source_name)
        source_descriptors = source_wallet.listdescriptors()["descriptors"]
        source_keys = source_wallet.gethdkeys()
        with WalletUnlock(source_wallet, "source secret"):
            expected = source_wallet.derivehdkey("m/87h/1h/4h", private=True)
            pasted = source_wallet.derivehdkey("m/87h/1h/0h")

        name = "New Taproot from a loaded wallet"
        signing_wallets = sorted(name for name in self.node.listwallets()
                                 if self.node.get_wallet_rpc(name).getwalletinfo()["private_keys_enabled"])
        source_choice = str(signing_wallets.index(source_name) + 1)
        new_inputs = [
            "1", "0", name, "1", "2", "n",
            "2", source_choice, "m/87'/1'/4'",
            "2", f"{pasted['origin']}{pasted['xpub']}", "n",
            "n", "1", "n", "source secret",
        ]
        before = self.node.listwalletdir()
        cancelled = self.run_cli(new_inputs, expected_returncode=1)
        assert cancelled.strip().endswith("Setup cancelled.")
        assert "resume" not in cancelled
        failed = self.run_cli([*new_inputs, "n", "y", "copy secret", "wrong repeat"], expected_returncode=1)
        assert "The passphrases do not match." in failed
        assert "resume" not in failed
        assert_equal(self.node.listwalletdir(), before)

        output = self.run_cli([*new_inputs, "y", "y", "", "n"])
        assert "1. Use the newly created wallet's key\n2. Obtain key from existing (loaded) wallet\n" in output
        assert "3. Read the xpub from a connected hardware wallet\n4. Paste an xpub" in output
        assert "Derivation paths in this wallet's descriptors:" in output
        assert output.count("m/84'/1'/0'") == 1
        assert output.count("m/86'/1'/0'") == 1
        assert "Cosigner name" not in output
        assert "Taproot spending requires a multisig script path." in output
        assert "\n\nFirst receive address:" in output
        assert "walletdisplayaddress RPC" in output
        assert "the following warning is expected" in output.lower()
        assert "Not all private keys provided." in output
        assert "Range not given" not in output
        assert f"Imported the descriptor into wallet {name!r}" in output
        descriptor = next(line for line in output.splitlines() if line.startswith("tr("))
        assert descriptor.startswith(f"tr({self.wizard.NUMS_H},{{pk(")
        destination = self.node.get_wallet_rpc(name)
        receive, change = destination.deriveaddresses(descriptor, 0)
        assert_equal(destination.getnewaddress(address_type="bech32m"), receive[0])
        assert_equal(destination.getrawchangeaddress("bech32m"), change[0])
        assert_equal(len(destination.listdescriptors()["descriptors"]), 2)
        assert all(desc["desc"].count("tprv") == 1 and expected["xprv"] in desc["desc"]
                   for desc in destination.listdescriptors(private=True)["descriptors"])
        assert_equal(source_wallet.listdescriptors()["descriptors"], source_descriptors)
        assert_equal(source_wallet.gethdkeys(), source_keys)
        assert_equal(source_wallet.getwalletinfo()["unlocked_until"], 0)

    def test_cli_creation_cancellation(self):
        self.log.info("Report a new wallet only after creating its signing key")
        name = "Cancelled after key generation"
        new_key_inputs = ["1", "0", name, "1", "1", "1", "", "2", self.keys[0], "n", "n", "1"]
        skipped = self.run_cli([*new_key_inputs, "n"])
        assert "resume" not in skipped
        assert name not in self.node.listwallets()
        cancelled = self.run_cli([*new_key_inputs, "y", ""], expected_returncode=1)
        assert f"Wallet {name!r} was created. Select it to resume setup." in cancelled
        assert name in self.node.listwallets()

    def test_cli_sharing(self):
        self.log.info("Obtain a key, exit, reload the wallet, and resume with the shared descriptor")
        participant = "Shared Descriptor Signer"
        obtained = self.run_cli([
            "2", "1", participant, "m/87'/1'/5'", "y", "signer passphrase", "signer passphrase", "2",
        ])
        assert "Paste an xpub" not in obtained
        assert "multisig coordinator or counterparty" in obtained
        assert "Resume with a shared descriptor" in obtained
        assert f"Make sure wallet {participant!r} is loaded, then select it." in obtained
        key = next(line for line in obtained.splitlines() if line.startswith("[") and "]tpub" in line)
        assert "/87h/1h/5h]" in key

        name = "Pasted Keys"
        assemble_inputs = ["1", "0", name, "2", "1", "2", self.keys[0], "n", "2", key, "n", "n", "1"]
        output = self.run_cli([*assemble_inputs, "n", "n", "y"])
        assert "1-of-2 Native SegWit" in output
        assert name not in self.node.listwallets()
        descriptor = next(line for line in output.splitlines() if line.startswith("wsh("))
        assert output.index(descriptor) > output.index("Share the public descriptor with your cosigners?")
        previewed = self.run_cli([*assemble_inputs, "", "n", "y"])
        assert "View the public descriptor? [Y/n]" in previewed
        assert_equal(previewed.count(descriptor), 1)
        assert previewed.index(descriptor) < previewed.index("Copy this public descriptor")

        self.node.unloadwallet(participant)
        assert participant not in self.node.listwallets()
        self.node.loadwallet(participant)
        names = sorted(self.node.listwallets())
        wrong_wallet = self.node.get_wallet_rpc("Bob")
        original_keys = wrong_wallet.gethdkeys()
        rejected = self.run_cli(["3", str(names.index("Bob") + 1), descriptor], expected_returncode=1)
        assert "Load and select the wallet that supplied your public key." in rejected
        assert_equal(wrong_wallet.gethdkeys(), original_keys)

        choice = str(names.index(participant) + 1)
        joined = self.run_cli(["3", choice, descriptor, "signer passphrase", "n", "y"])
        assert key not in joined
        assert descriptor not in joined
        assert f"Imported the descriptor into wallet {participant!r}." in joined
        wallet = self.node.get_wallet_rpc(participant)
        assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        first_address = wallet.getnewaddress(address_type="bech32")
        assert f"First receive address: {first_address}" in output
        assert f"First receive address: {first_address}" in joined

        self.log.info("Use an existing wallet and wait for the descriptor in the same wizard")
        name = "Existing Shared Descriptor Signer"
        wallet = self.node.get_wallet_rpc(self.node.createwallet(name)["name"])
        path = "m/87h/1h/6h"
        key = self.wizard.generate_key(wallet, master_xpub=self.wizard.copy_source_master(wallet), derivation=path)
        descriptor = descsum_create(self.wizard.build_descriptor([self.keys[0], key], 2, "bech32"))
        signing_wallets = sorted(name for name in self.node.listwallets()
                                 if self.node.get_wallet_rpc(name).getwalletinfo()["private_keys_enabled"])
        choice = str(signing_wallets.index(name) + 1)
        inputs = ["2", "2", choice, path]
        obtained = self.run_cli([*inputs, "2"])
        assert key in obtained
        assert f"Make sure wallet {name!r} is loaded, then select it." in obtained
        joined = self.run_cli([*inputs, "1", descriptor, "n", "y"])
        assert key in joined
        assert f"Imported the descriptor into wallet {name!r}." in joined
        assert_equal(wallet.getnewaddress(address_type="bech32"), wallet.deriveaddresses(descriptor, 0)[0][0])

    def test_cli_timelocked_fallbacks(self):
        self.log.info("Assemble and join a MuSig2 policy with immediate, relative and absolute fallbacks")
        name = "Timelocked Coordinator"
        max_relative = self.wizard.SEQUENCE_LOCKTIME_MASK
        absolute_height = self.node.getblockcount() + 106
        absolute_time = int(time()) + 3600
        output = self.run_cli([
            "1", "0", name, "2", "2", "y",
            "2", self.keys[0], "n", "2", self.keys[1], "n", "n",
            "y", "C",
            "y", "", "", "",
            "y", "2", "3", "c",
            "y", "", "", str(max_relative + 1), "",
            "y", "", "", "2",
            "y", "", "2", str(absolute_height),
            "y", "", "3", str(self.wizard.MAX_ABSOLUTE_LOCKTIME + 1), str(absolute_time),
            "n", "", "y", "n",
        ])
        assert_equal(output.count("Fallback cancelled."), 2)
        assert "Script-path fallback 1 requires 2 of 2 signatures without a timelock." in output
        assert f"Enter a number from 0 to {max_relative}." in output
        assert f"Script-path fallback 2 requires 1 of 2 signatures after a relative delay of {max_relative} blocks." in output
        assert f"Enter a number from {self.wizard.LOCKTIME_THRESHOLD} to {self.wizard.MAX_ABSOLUTE_LOCKTIME}." in output
        assert "The Bitcoin Core GUI cannot spend through timelocked script paths." in output
        descriptor = next(line for line in output.splitlines() if line.startswith("tr(musig("))
        assert "sortedmulti_a(2," in descriptor
        assert_equal(descriptor.count(f"and_v(v:older({max_relative}),pk("), 2)
        assert_equal(descriptor.count(f"and_v(v:after({absolute_time}),pk("), 2)
        assert "multi_a(1," not in descriptor
        policy = self.wizard.analyze_descriptor(self.node, descriptor)
        assert_equal(policy["script_paths"], [
            self.wizard.ScriptPath(2),
            self.wizard.ScriptPath(1, "older", max_relative),
            self.wizard.ScriptPath(1, "older", 2),
            self.wizard.ScriptPath(1, "after", absolute_height),
            self.wizard.ScriptPath(1, "after", absolute_time),
        ])
        choice = str(sorted(self.node.listwallets()).index("Bob") + 1)
        joined = self.run_cli(["3", choice, descriptor, "n", "y"])
        assert "Imported the descriptor into wallet 'Bob'." in joined
        assert f"after block height {absolute_height}" in joined
        assert f"Unix timestamp {absolute_time}" in joined
        wallet = self.node.get_wallet_rpc("Bob")
        address = wallet.getnewaddress(address_type="bech32m")
        assert f"First receive address: {address}" in output
        assert f"First receive address: {address}" in joined

        self.log.info("Spend through all three types of timelocked fallback via RPC")
        funder = self.node.get_wallet_rpc(self.default_wallet_name)
        mining_address = funder.getnewaddress()
        self.generatetoaddress(self.node, 101, mining_address)
        relative_txid = funder.sendtoaddress(address, 0.01)
        height_txid = funder.sendtoaddress(address, 0.01)
        time_txid = funder.sendtoaddress(address, 0.01)
        self.generatetoaddress(self.node, 1, mining_address)
        coins = {coin["txid"]: coin["vout"] for coin in wallet.listunspent(addresses=[address])}

        def sign_fallback(txid, sequence, locktime):
            psbt = self.node.createpsbt(
                [{"txid": txid, "vout": coins[txid], "sequence": sequence}],
                [{funder.getnewaddress(): 0.009}], locktime,
            )
            result = wallet.walletprocesspsbt(psbt)
            assert result["complete"], result
            witness = self.node.decoderawtransaction(result["hex"])["vin"][0]["txinwitness"]
            assert_equal(len(witness), 3)  # Signature, pk() script and control block.
            return result["hex"]

        relative = sign_fallback(relative_txid, 2, 0)
        block_height = sign_fallback(height_txid, 0xFFFFFFFE, absolute_height)
        timestamp = sign_fallback(time_txid, 0xFFFFFFFE, absolute_time)
        assert_equal(self.node.testmempoolaccept([relative])[0]["reject-reason"], "non-BIP68-final")
        assert_equal(self.node.testmempoolaccept([block_height])[0]["reject-reason"], "non-final")
        assert_equal(self.node.testmempoolaccept([timestamp])[0]["reject-reason"], "non-final")
        self.generatetoaddress(self.node, 1, mining_address)
        self.node.sendrawtransaction(relative)
        self.generatetoaddress(self.node, absolute_height - self.node.getblockcount(), mining_address)
        self.node.sendrawtransaction(block_height)
        self.node.setmocktime(absolute_time + 1)
        try:
            self.generatetoaddress(self.node, 6, mining_address)
            self.node.sendrawtransaction(timestamp)
        finally:
            self.node.setmocktime(0)

    def test_cli_signer_set_fallbacks(self):
        self.log.info("Choose both 2-of-3 fallback layouts and spend using a split leaf")
        coordinator = "Split Fallback Coordinator"
        signer_name = "Third Split Signer"
        signer = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, signer_name))
        third_key = self.wizard.generate_key(signer)
        output = self.run_cli([
            "1", "0", coordinator, "2", "2", "y",
            "2", self.keys[0], "n", "2", self.keys[1], "n",
            "y", "2", third_key, "n", "n",
            "y", "", "", "",
            "y", "2", "", "2", "2",
            "y", "2", "2", "100000", "",
            "n", "", "y", "n",
        ])
        assert "One leaf per signer set (3 leaves, reveals only the signing keys)" in output
        assert "3 leaves, one per signer set." in output
        descriptor = next(line for line in output.splitlines() if line.startswith("tr(musig("))
        assert_equal(descriptor.count("and_v(v:older(2),multi_a(2,"), 3)
        assert_equal(descriptor.count("and_v(v:after(100000),multi_a(2,"), 1)
        policy = self.wizard.analyze_descriptor(self.node, descriptor)
        assert policy["script_paths"][1].use_signer_sets
        assert not policy["script_paths"][2].use_signer_sets

        wallets = sorted(self.node.listwallets())
        for name in ("Alice", signer_name):
            joined = self.run_cli(["3", str(wallets.index(name) + 1), descriptor, "n", "y"])
            assert f"Imported the descriptor into wallet {name!r}." in joined
        address = signer.getnewaddress(address_type="bech32m")
        funder = self.node.get_wallet_rpc(self.default_wallet_name)
        mining_address = funder.getnewaddress()
        self.generatetoaddress(self.node, 101, mining_address)
        txid = funder.sendtoaddress(address, 0.01)
        self.generatetoaddress(self.node, 2, mining_address)
        (coin,) = signer.listunspent(addresses=[address])
        psbt = self.node.createpsbt(
            [{"txid": txid, "vout": coin["vout"], "sequence": 2}],
            [{funder.getnewaddress(): 0.009}],
        )
        partial = self.node.get_wallet_rpc("Alice").walletprocesspsbt(psbt)["psbt"]
        signed = signer.walletprocesspsbt(partial)
        assert signed["complete"], signed
        witness = self.node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]
        assert_equal(len(witness), 4)  # Two signatures, script and control block.
        script = self.node.decodescript(witness[-2])["asm"]
        assert_equal(script.count("OP_CHECKSIGADD"), 1)
        self.node.sendrawtransaction(signed["hex"])

    def test_external_musig_cli(self):
        self.log.info("Set up key-path-only MuSig2 with both manual and connected external keys")
        external = self.node.get_wallet_rpc(self.wizard.create_wallet(self.node, "External key source"))
        manual_key = self.wizard.generate_key(external)
        manual_fingerprint, _, manual_xpub = split_key_expression(manual_key)
        manual_output = self.run_cli([
            "1", "0", "Manual MuSig", "1", "2", "y",
            "1", "",
            "2", manual_xpub, "", manual_fingerprint, "y",
            "n", "n", "y", "", "n", "y", "y",
        ])
        assert_equal(manual_output.count("Derivation path [m/87'/1'/0']"), 2)
        assert "MuSig2 is N-of-N." in manual_output
        assert "external MuSig2 signers requires additional wallet software" in manual_output
        assert "Try the full workflow on a test network" not in manual_output
        assert "Signer 1 of N\nIf this is a cosigner" in manual_output
        assert "Total number of signing keys" not in manual_output
        assert "Number of signatures required" not in manual_output
        assert manual_output.index("Signer 2 of N") < manual_output.index("Add another signer?") < manual_output.index("Add a script-path fallback?")
        assert "External key source [" not in manual_output
        assert "cannot yet spend through the MuSig2 key path with external signers" in manual_output
        assert manual_output.index("verify receive addresses on your hardware wallet") > manual_output.index("Imported the descriptor")
        assert manual_output.index("\ntr(musig(") > manual_output.index("Share the public descriptor with your cosigners?")

        custom_path = "m/86h/1h/9h"
        device_key = self.wizard.generate_key(external, derivation=custom_path)
        fingerprint, _, xpub = split_key_expression(device_key)
        mock_hwi = Path(self.options.tmpdir) / "wizard-hwi.py"
        mock_hwi.write_text(f"""import json
from pathlib import Path
import sys

args = sys.argv[1:]
connect_later = args[:1] == ["--connect-later"]
if connect_later:
    args.pop(0)
if args == ["--chain", "regtest", "enumerate"]:
    devices = [
        {{"model": "Ledger Nano X", "type": "ledger", "path": "hid:wallet A", "fingerprint": {manual_fingerprint!r}}},
        {{"model": "Trezor Safe 3", "type": "trezor", "path": "hid:wallet B", "fingerprint": {fingerprint!r}}},
        {{"model": "Locked wallet", "error": "Device needs a PIN"}},
    ]
    if connect_later:
        connected = Path(__file__).with_suffix(".connected")
        devices = devices[1:2] if connected.exists() else []
        connected.touch()
    print(json.dumps(devices))
elif args == ["--device-type", "ledger", "--device-path", "hid:wallet A", "--chain", "regtest", "getxpub", "m/87h/1h/0h"]:
    print(json.dumps({{"xpub": {manual_xpub!r}}}))
elif args == ["--device-type", "trezor", "--device-path", "hid:wallet B", "--chain", "regtest", "getxpub", {custom_path!r}]:
    print(json.dumps({{"xpub": {xpub!r}}}))
else:
    raise SystemExit("Unexpected HWI arguments")
""", encoding="utf-8")
        signer_args = ("--hwi", shlex.join([sys.executable, str(mock_hwi)]))
        delayed_signer_args = ("--hwi", shlex.join([sys.executable, str(mock_hwi), "--connect-later"]))
        obtained = self.run_cli(["2", "3", "", "R", "1", custom_path, "2"], *delayed_signer_args)
        assert device_key in obtained
        assert_equal(obtained.count("Connect and unlock your hardware wallets"), 1)
        assert_equal(obtained.count(f"1. Trezor Safe 3 ({fingerprint})"), 2)
        assert obtained.index("Hardware wallet [1–1 or R to refresh]") < obtained.index("Derivation path")
        assert "Paste an xpub" not in obtained
        assert "Use the same hardware wallet and derivation path when you resume." in obtained
        assert "is loaded" not in obtained
        name = "Resume with Hardware"
        descriptor = descsum_create(self.wizard.build_descriptor(
            [self.keys[0], device_key], 2, "bech32m", key_path_only=True,
        ))
        resumed = self.run_cli(["3", "0", name, descriptor, "y", "2", custom_path, "n", "y"], *signer_args)
        assert f"Imported the descriptor into wallet {name!r}." in resumed
        assert "cannot yet spend through the MuSig2 key path with external signers" in resumed
        hardware_wallet = self.node.get_wallet_rpc(name)
        assert hardware_wallet.getwalletinfo()["external_signer"]
        assert not hardware_wallet.getwalletinfo()["private_keys_enabled"]
        assert_equal(hardware_wallet.getnewaddress(address_type="bech32m"),
                     hardware_wallet.deriveaddresses(descriptor, 0)[0][0])
        choice = str(sorted(self.node.listwallets()).index(name) + 1)
        rejected = self.run_cli(
            ["3", choice, descriptor, "y", "1", ""], *signer_args, expected_returncode=1,
        )
        assert "This descriptor does not include the public key you obtained." in rejected

        name = self.node.createwallet("Connected MuSig")["name"]
        wallet = self.node.get_wallet_rpc(name)
        original_descriptors = {desc["desc"] for desc in wallet.listdescriptors()["descriptors"]}
        existing_choice = str(sorted(self.node.listwallets()).index(name) + 1)
        device_output = self.run_cli([
            "1", existing_choice, "2", "y",
            "3", "2", "m/86'/1'/9'",
            "3", "1", "",
            "y", "1", "",
            "y", "2", self.keys[0], "n",
            "n", "y", "2", "", "", "", "n",
            "1", "y", "y", "n",
        ], "--hwi", shlex.join([sys.executable, str(mock_hwi)]))
        assert f"{name!r} ({len(original_descriptors)} descriptors, private keys enabled)" in device_output
        assert "Importing will set the active Taproot descriptors" in device_output
        assert "Importing will also enable external signing" in device_output
        assert_equal(device_output.count("Hardware wallet [1–2 or R to refresh]"), 2)
        assert "Connect and unlock your hardware wallets" not in device_output
        assert_equal(device_output.count("Add another signer?"), 3)
        overview = device_output[device_output.index("4-of-4 Taproot MuSig2"):]
        assert f"  Ledger Nano X {manual_fingerprint}" in overview
        assert f"  Trezor Safe 3 {fingerprint}" in overview
        assert f"1. Ledger Nano X ({manual_fingerprint})" in device_output
        assert f"2. Trezor Safe 3 ({fingerprint})" in device_output

        assert "Script-path fallback 1 requires 2 of 4 signatures without a timelock." in device_output
        for name, output, cosigner_keys, own_index, prior in (
            ("Manual MuSig", manual_output, [manual_key], 0, set()),
            ("Connected MuSig", device_output, [device_key, manual_key, self.keys[0]], 2, original_descriptors),
        ):
            wallet = self.node.get_wallet_rpc(name)
            info = wallet.getwalletinfo()
            assert_equal(info["blank"], not prior)
            assert info["external_signer"] and info["private_keys_enabled"]
            descriptors = wallet.listdescriptors()["descriptors"]
            assert_equal(len(descriptors), len(prior) + 3)
            assert prior.issubset({desc["desc"] for desc in descriptors})
            assert_equal(sum(desc["desc"].startswith("unused(") and not desc["active"] for desc in descriptors), 1)
            assert_equal(sum(desc["desc"].startswith("tr(musig(") and desc["active"] for desc in descriptors), 2)
            descriptor = next(line for line in output.splitlines() if line.startswith("tr(musig("))
            policy = self.wizard.analyze_descriptor(wallet, descriptor)
            assert_equal(policy["threshold"], 2)
            assert_equal(policy["keys"][:own_index] + policy["keys"][own_index + 1:], cosigner_keys)
            receive, change = wallet.deriveaddresses(descriptor, 0)
            assert_equal(wallet.getnewaddress(address_type="bech32m"), receive[0])
            assert_equal(wallet.getrawchangeaddress(address_type="bech32m"), change[0])

        self.log.info("Copy only the derived signing key from an existing wallet")
        source_name = self.node.createwallet("MuSig source", passphrase="source secret")["name"]
        source_wallet = self.node.get_wallet_rpc(source_name)
        source_descriptors = source_wallet.listdescriptors()["descriptors"]
        source_keys = source_wallet.gethdkeys()
        with WalletUnlock(source_wallet, "source secret"):
            expected = source_wallet.derivehdkey("m/87h/1h/0h", private=True)
        existing_choice = str(sorted(self.node.listwallets()).index(source_name) + 1)
        copy_name = "MuSig copy"
        setup_inputs = [
            "1", existing_choice, "2", "y",
            "1", "",
            "2", manual_key, "y",
            "n", "n",
            "2", copy_name, "source secret",
        ]
        self.run_cli([*setup_inputs, "n", "n", "n"])
        assert copy_name not in self.node.listwallets()

        output = self.run_cli([*setup_inputs, "y", "y", "copy secret", "copy secret", "n"])
        assert f"Imported the descriptor into wallet {copy_name!r}" in output
        assert "\n\nThe fresh wallet" in output
        assert "\n\nWarning: Bitcoin Core and HWI cannot yet spend" in output
        assert output.index("on-device address verification") < output.index("will contain only") < output.index("cannot yet spend")
        assert "tprv" not in output
        assert_equal(source_wallet.listdescriptors()["descriptors"], source_descriptors)
        assert_equal(source_wallet.gethdkeys(), source_keys)
        assert_equal(source_wallet.getwalletinfo()["external_signer"], False)
        assert_equal(source_wallet.getwalletinfo()["unlocked_until"], 0)

        copied = self.node.get_wallet_rpc(copy_name)
        info = copied.getwalletinfo()
        assert info["blank"] and info["external_signer"] and info["private_keys_enabled"]
        assert_equal(info["unlocked_until"], 0)
        descriptors = copied.listdescriptors()["descriptors"]
        assert_equal(len(descriptors), 2)
        assert all(desc["active"] and desc["desc"].startswith("tr(musig(") for desc in descriptors)
        # gethdkeys does not enumerate the participants of a musig() expression.
        with WalletUnlock(copied, "copy secret"):
            private_descriptors = copied.listdescriptors(private=True)["descriptors"]
        assert all(desc["desc"].count("tprv") == 1 and expected["xprv"] in desc["desc"]
                   for desc in private_descriptors)
        descriptor = next(line for line in output.splitlines() if line.startswith("tr(musig("))
        receive, change = copied.deriveaddresses(descriptor, 0)
        assert_equal(copied.getnewaddress(address_type="bech32m"), receive[0])
        assert_equal(copied.getrawchangeaddress("bech32m"), change[0])

    def test_import_second_multisig(self):
        """A wallet that already holds a multisig can join another one."""
        wallet = self.node.get_wallet_rpc("Alice")
        first = self.setup_cosigners(wallet)
        self.wizard.assemble(wallet, first, threshold=2)
        wallets = [self.node.get_wallet_rpc(cosigner["name"]) for cosigner in first["cosigners"]]
        for cosigner_wallet in wallets:
            self.wizard.import_descriptor(cosigner_wallet, first)

        assert self.wizard.verify(wallets[0], first)["holds_your_key"]

        second = self.wizard.setup("Second Vault")
        for cosigner, cosigner_wallet in zip(first["cosigners"], wallets):
            key = self.wizard.generate_key(cosigner_wallet, account=1)
            self.wizard.add_cosigner(wallet, second, cosigner["name"], key, account=1)
        self.wizard.assemble(wallet, second, threshold=2)
        expected = self.wizard.verify(wallets[0], second)["first_address"]
        for cosigner_wallet in wallets:
            self.wizard.import_descriptor(cosigner_wallet, second)
            assert_equal(cosigner_wallet.deriveaddresses(second["descriptor"], 0)[0][0], expected)

        assert_equal(wallets[0].getnewaddress(address_type="bech32"), expected)


if __name__ == '__main__':
    MultisigWizardTest(__file__).main()
