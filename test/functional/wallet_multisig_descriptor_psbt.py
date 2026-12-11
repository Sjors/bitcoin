#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a basic M-of-N multisig setup between multiple people using descriptor wallets and PSBTs, as well as a signing flow.

This is meant to be documentation as much as functional tests, so it is kept as simple and readable as possible.
"""

import importlib
import os
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
)


class WalletMultisigDescriptorPSBTTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-keypool=100"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def _check_psbt(psbt, to, value, multisig):
        """Helper function for any of the N participants to check the psbt with decodepsbt and verify it is OK before signing."""
        decoded = multisig.decodepsbt(psbt)
        amount = 0
        for psbt_out in decoded["outputs"]:
            address = psbt_out["script"]["address"]
            assert_equal(multisig.getaddressinfo(address)["ischange"], address != to)
            if address == to:
                amount += psbt_out["amount"]
        assert_approx(amount, float(value), vspan=0.001)

    def setup_participants(self, wizard):
        """Exchange BIP 87 keys and import the shared descriptor into each participant's wallets."""
        setup = wizard.setup(self.name)
        signers = []
        for i in range(self.N):
            name = wizard.create_wallet(self.node, f"participant_{i}")
            signer = self.node.get_wallet_rpc(name)
            wizard.add_cosigner(self.node, setup, name, wizard.generate_key(signer))
            signers.append(signer)
        wizard.assemble(self.node, setup, threshold=self.M)

        multisigs = []
        for i, signer in enumerate(signers):
            # Import the descriptor so this wallet can sign with its BIP 87 key.
            assert wizard.verify(signer, setup)["holds_your_key"]
            wizard.import_descriptor(signer, setup)

            # Each signer also has a watch-only copy to create and check PSBTs.
            name = wizard.create_wallet(self.node, f"{self.name}_{i}", holds_key=False)
            multisig = self.node.get_wallet_rpc(name)
            wizard.import_descriptor(multisig, setup)
            multisigs.append(multisig)
        return signers, multisigs

    def run_test(self):
        self.M = 2
        self.N = 3
        self.node = self.nodes[0]
        self.name = f"{self.M}_of_{self.N}_multisig"
        self.log.info(f"Testing {self.name}...")

        contrib_dir = os.path.join(self.config["environment"]["SRCDIR"], "contrib")
        sys.path.insert(0, contrib_dir)
        wizard = importlib.import_module("multisig-setup")

        self.log.info("Set up the signing and watch-only wallets with the multisig wizard...")
        signers, multisigs = self.setup_participants(wizard)

        self.log.info("Check that every participant's multisig generates the same addresses...")
        for _ in range(10):  # we check that the first 10 generated addresses are the same for all participant's multisigs
            receive_addresses = [multisig.getnewaddress() for multisig in multisigs]
            for address in receive_addresses:
                assert_equal(address, receive_addresses[0])
            change_addresses = [multisig.getrawchangeaddress() for multisig in multisigs]
            for address in change_addresses:
                assert_equal(address, change_addresses[0])

        self.log.info("Get a mature utxo to send to the multisig...")
        coordinator_wallet = self.node.get_wallet_rpc(self.default_wallet_name)
        self.generatetoaddress(self.node, 101, coordinator_wallet.getnewaddress())

        deposit_amount = 6.15
        multisig_receiving_address = multisigs[0].getnewaddress()
        self.log.info("Send funds to the resulting multisig receiving address...")
        coordinator_wallet.sendtoaddress(multisig_receiving_address, deposit_amount)
        self.generate(self.node, 1)
        for participant in multisigs:
            assert_approx(participant.getbalance(), deposit_amount, vspan=0.001)

        self.log.info("Send a transaction from the multisig!")
        recipient_wallet = self.node.get_wallet_rpc(self.node.createwallet("recipient")["name"])
        to = recipient_wallet.getnewaddress()
        value = 1
        self.log.info("First, make a sending transaction, created using `walletcreatefundedpsbt` (anyone can initiate this)...")
        psbt = multisigs[0].walletcreatefundedpsbt(inputs=[], outputs={to: value}, feeRate=0.00010)

        psbts = []
        self.log.info("Now at least M users check the psbt with decodepsbt and (if OK) signs it with walletprocesspsbt...")
        for m in range(self.M):
            signers_multisig = multisigs[m]
            self._check_psbt(psbt["psbt"], to, value, signers_multisig)
            signing_wallet = signers[m]
            partially_signed_psbt = signing_wallet.walletprocesspsbt(psbt["psbt"])
            psbts.append(partially_signed_psbt["psbt"])

        self.log.info("Finally, collect the signed PSBTs with combinepsbt, finalizepsbt, then broadcast the resulting transaction...")
        combined = coordinator_wallet.combinepsbt(psbts)
        self.log.debug(coordinator_wallet.analyzepsbt(combined))
        finalized = coordinator_wallet.finalizepsbt(combined)
        coordinator_wallet.sendrawtransaction(finalized["hex"])

        self.log.info("Check that balances are correct after the transaction has been included in a block.")
        self.generate(self.node, 1)
        assert_approx(multisigs[0].getbalance(), deposit_amount - value, vspan=0.001)
        assert_equal(recipient_wallet.getbalance(), value)

        self.log.info("Send another transaction from the multisig, this time with a daisy chained signing flow (one after another in series)!")
        psbt = multisigs[0].walletcreatefundedpsbt(inputs=[], outputs={to: value}, feeRate=0.00010)
        for m in range(self.M):
            signers_multisig = multisigs[m]
            self._check_psbt(psbt["psbt"], to, value, signers_multisig)
            signing_wallet = signers[m]
            psbt = signing_wallet.walletprocesspsbt(psbt["psbt"])
            assert_equal(psbt["complete"], m == self.M - 1)
        coordinator_wallet.sendrawtransaction(psbt["hex"])

        self.log.info("Check that balances are correct after the transaction has been included in a block.")
        self.generate(self.node, 1)
        assert_approx(multisigs[0].getbalance(), deposit_amount - (value * 2), vspan=0.001)
        assert_equal(recipient_wallet.getbalance(), value * 2)


if __name__ == "__main__":
    WalletMultisigDescriptorPSBTTest(__file__).main()
