import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tl_chain.cli import Chain, DOMAIN, Guest, Refused, merkle, sign

APP=[str(Path(sys.executable).parent/"tl-chain")] if os.environ.get("LEDGER_INSTALLED") else [sys.executable,"-m","tl_chain.cli"]


class Verify(unittest.TestCase):
    def call(self,args,code=0,data=None):
        r=subprocess.run([*APP,*args],input=b"" if data is None else json.dumps(data).encode(),
                         capture_output=True,timeout=140)
        self.assertEqual((r.returncode,r.stderr),(code,b""),(r.stdout,r.stderr))
        return json.loads(r.stdout)

    @classmethod
    def setUpClass(cls):
        r=subprocess.run([*APP,"--grant","publish","--grant","verify","demo"],
                         capture_output=True,timeout=140)
        if r.returncode or r.stderr:
            raise RuntimeError((r.returncode,r.stderr,r.stdout))
        cls.sample=json.loads(r.stdout)

    def test_01_two_validator_demo(self):
        self.assertEqual(self.sample["state"]["balances"],{"ada":22,"ben":5,"cleo":3})
        self.assertEqual(self.sample["state"]["height"],2)
        self.assertEqual(self.call(["--grant","verify","replay"],data=self.sample["bundle"]),self.sample["state"])

    def test_02_bad_block_link_and_hash(self):
        bad=copy.deepcopy(self.sample["bundle"])
        bad["blocks"][1]["payload"]["previous"]="0"*64
        r=self.call(["--grant","verify","replay"],2,bad)
        self.assertEqual(r["error"],"block_link_mismatch")
        bad=copy.deepcopy(self.sample["bundle"])
        bad["blocks"][0]["payload"]["root"]="0"*64
        self.assertEqual(self.call(["--grant","verify","replay"],2,bad)["error"],"merkle_mismatch")

    def test_03_corrupted_signature(self):
        bad=copy.deepcopy(self.sample["bundle"])
        signature=bad["blocks"][0]["signature"]
        bad["blocks"][0]["signature"]=("00" if signature[:2]!="00" else "01")+signature[2:]
        r=self.call(["--grant","verify","replay"],2,bad)
        self.assertEqual(r["error"],"invalid_signature")

    def test_04_governed_atomicity_and_repeat(self):
        a,b,leader=[Ed25519PrivateKey.generate() for _ in range(3)]
        g=Guest({"publish","verify"})
        model=Chain({"ledger":DOMAIN,"leader":leader.public_key().public_bytes_raw().hex(),
                     "contract_limit":4,"accounts":{
                        "a":{"balance":8,"public":a.public_key().public_bytes_raw().hex()},
                        "b":{"balance":0,"public":b.public_key().public_bytes_raw().hex()}}},g)
        def tx(n,units):
            data={"owner":"a","recipient":"b","nonce":n,"units":units,"manifest":model.identity}
            return {"payload":data,"signature":sign(a,"transfer",data)}
        before=model.state()
        one=tx(1,3)
        bad=model.propose(leader,[one,tx(2,5)])
        with self.assertRaisesRegex(Refused,"ledger_policy_refused"):
            model.apply(bad)
        self.assertEqual(model.state(),before)
        model.apply(model.propose(leader,[one]))
        after=model.state()
        with self.assertRaisesRegex(Refused,"ledger_policy_refused"):
            model.apply(model.propose(leader,[one]))
        self.assertEqual(model.state(),after)

    def test_05_no_grants_no_report(self):
        self.assertEqual(self.call(["replay"],2,self.sample["bundle"]),{"error":"ledger_policy_refused"})
        self.assertEqual(self.call(["--grant","verify","demo"],2),{"error":"ledger_policy_refused"})

    def test_06_merkle_is_order_sensitive(self):
        values=[{"row":1},{"row":2},{"row":3}]
        self.assertEqual(merkle(values),merkle(copy.deepcopy(values)))
        self.assertNotEqual(merkle(values),merkle(values[::-1]))
        self.assertNotEqual(merkle(values),merkle(values+[{"row":4}]))


if __name__=="__main__":
    unittest.main(verbosity=2)
