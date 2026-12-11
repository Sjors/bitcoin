#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the multisig setup wizard in contrib/multisig-setup.py."""

import importlib
import os
import subprocess
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.descriptors import descsum_create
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
                (f"tr(musig({','.join(keys)}){suffix},{{sortedmulti_a(2,{paths}),pk({keys[0]}{suffix})}})", "Expected sortedmulti_a(...)"),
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
        skipped = self.run_cli(["3", "0", "Bob", unloaded, name, descriptor, "n", "n"])
        assert "0. Create a new wallet\n\nUse an existing wallet:\n" in skipped
        assert_equal(skipped.count("Enter an unused name for the new wallet."), 2)
        assert "Import skipped." in skipped
        assert "resume" not in skipped
        assert_equal(self.node.listwalletdir(), before)

        output = self.run_cli(["3", "0", name, descriptor, "n", "y"])
        assert f"First receive address: {first_address}" in output, output
        assert "\n\nAction [1–3]: " in output
        assert descriptor not in output
        watcher = self.node.get_wallet_rpc(name)
        assert_equal(watcher.getwalletinfo()["private_keys_enabled"], False)
        assert_equal(watcher.getnewaddress(address_type="bech32"), first_address)

        existing_choice = str(sorted(self.node.listwallets()).index(name) + 1)
        output = self.run_cli(["3", existing_choice, descriptor, "y", "y"])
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
            "1", f"{pasted['origin']}{pasted['xpub']}",
            "n", "1", "source secret",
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
        assert "3. Paste an xpub" in output
        assert "Derivation paths in this wallet's descriptors:" in output
        assert output.count("m/84'/1'/0'") == 1
        assert output.count("m/86'/1'/0'") == 1
        assert "Cosigner name" not in output
        assert "Taproot spending requires the multisig script path." in output
        assert "\n\nFirst receive address:" in output
        assert "the following warning is expected" in output.lower()
        assert "Not all private keys provided." in output
        assert "Range not given" not in output
        assert f"Imported the descriptor into wallet {name!r}" in output
        descriptor = next(line for line in output.splitlines() if line.startswith("tr("))
        assert descriptor.startswith(f"tr({self.wizard.NUMS_H},sortedmulti_a(")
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
        new_key_inputs = ["1", "0", name, "1", "1", "1", "", "1", self.keys[0], "n", "1"]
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
        assemble_inputs = ["1", "0", name, "2", "1", "1", self.keys[0], "1", key, "n", "1"]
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
