from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT=Path(__file__).resolve().parent
CAP=131072
DOMAIN="TL-FIXTURE-CHAIN-1"
GENESIS="0"*64


class Refused(Exception):
    pass


def wire(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode()


def distinct(items):
    out={}
    for k,v in items:
        if k in out:
            raise ValueError
        out[k]=v
    return out


def invalid(_):
    raise ValueError


def read():
    raw=sys.stdin.buffer.read(CAP+1)
    if len(raw)>CAP:
        raise ValueError
    return json.loads(raw.decode(),object_pairs_hook=distinct,parse_constant=invalid)


def fields(obj,*keys):
    if type(obj) is not dict or set(obj)!=set(keys):
        raise ValueError


def integer(x, lo, hi):
    if type(x) is not int or not lo<=x<=hi:
        raise ValueError
    return x


def address(x):
    if type(x) is not str or re.fullmatch(r"[a-z][a-z0-9_-]{0,23}",x) is None:
        raise ValueError
    return x


def octets(x,n):
    if type(x) is not str or re.fullmatch(rf"[0-9a-f]{{{2*n}}}",x) is None:
        raise ValueError
    return bytes.fromhex(x)


def h(data):
    return hashlib.sha256(data).digest()


def merkle(entries):
    if not entries:
        return h(b"local-ledger-empty").hex()
    level=[h(b"\x00"+wire(x)) for x in entries]
    while len(level)>1:
        if len(level)%2:
            level.append(level[-1])
        level=[h(b"\x01"+level[i]+level[i+1]) for i in range(0,len(level),2)]
    return level[0].hex()


def sign(key,kind,body):
    return key.sign(wire([DOMAIN,kind,body])).hex()


def verify(public,kind,body,signed):
    try:
        Ed25519PublicKey.from_public_bytes(octets(public,32)).verify(
            octets(signed,64),wire([DOMAIN,kind,body]))
    except InvalidSignature as exc:
        raise Refused("invalid_signature") from exc


class Guest:
    def __init__(self,grants):
        self.bin=shutil.which("thirsty")
        self.grants=grants
        if not self.bin or self.invoke(["--version"])!=b"Thirsty-Lang 0.9.25\n":
            raise Refused("runtime_mismatch")

    def invoke(self,argv,data=b""):
        try:
            p=subprocess.run([self.bin,*argv],input=data,capture_output=True,timeout=30)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise Refused("runtime_unavailable") from exc
        if p.returncode or p.stderr:
            raise Refused("runtime_refused")
        return p.stdout

    def require(self,operation,**facts):
        request={"op":operation,**facts,**{k:k in self.grants for k in ("publish","verify")}}
        out=self.invoke(["run","--policy",str(ROOT/"runner.tarl"),"--authority","fixture-ledger",
                         "--max-stdin-bytes","4096","--max-stdout-bytes","1024","--max-steps","6000",
                         str(ROOT/"ledger.thirsty")],wire(request)+b"\n")
        if out!=wire(operation)+b"\n":
            raise Refused("ledger_policy_refused")


@dataclass
class Chain:
    manifest: dict
    guest: Guest

    def __post_init__(self):
        fields(self.manifest,"leader","accounts","contract_limit","ledger")
        if self.manifest["ledger"]!=DOMAIN:
            raise ValueError
        octets(self.manifest["leader"],32)
        integer(self.manifest["contract_limit"],0,10000)
        accounts=self.manifest["accounts"]
        if type(accounts) is not dict or not 2<=len(accounts)<=16:
            raise ValueError
        self.balances={}; self.nonces={}; pubs=set()
        for who,info in accounts.items():
            address(who); fields(info,"balance","public")
            self.balances[who]=integer(info["balance"],0,100000)
            pub=octets(info["public"],32)
            if pub in pubs:
                raise ValueError
            pubs.add(pub); self.nonces[who]=0
        self.tip=GENESIS
        self.height=0
        self.identity=h(wire(self.manifest)).hex()

    def state(self):
        return {"height":self.height,"tip":self.tip,"balances":self.balances.copy(),
                "nonces":self.nonces.copy(),"manifest_sha256":self.identity}

    def apply(self,block):
        self.guest.require("verify")
        fields(block,"payload","signature")
        payload=block["payload"]
        fields(payload,"height","previous","manifest","root","transactions")
        if (integer(payload["height"],1,16)!=self.height+1 or payload["previous"]!=self.tip
                or payload["manifest"]!=self.identity):
            raise Refused("block_link_mismatch")
        tx=payload["transactions"]
        if type(tx) is not list or not 1<=len(tx)<=8:
            raise ValueError
        if merkle(tx)!=payload["root"]:
            raise Refused("merkle_mismatch")
        verify(self.manifest["leader"],"block",payload,block["signature"])
        balances=self.balances.copy(); nonces=self.nonces.copy()
        for signed in tx:
            fields(signed,"payload","signature")
            raw=signed["payload"]
            fields(raw,"owner","recipient","nonce","units","manifest")
            if raw["manifest"]!=self.identity:
                raise Refused("transaction_ledger_mismatch")
            owner,recipient=address(raw["owner"]),address(raw["recipient"])
            if owner not in balances or recipient not in balances:
                raise Refused("unknown_account")
            units=integer(raw["units"],1,10000); nonce=integer(raw["nonce"],1,128)
            verify(self.manifest["accounts"][owner]["public"],"transfer",raw,signed["signature"])
            self.guest.require("transfer",owner=owner,recipient=recipient,units=units,nonce=nonce,
                    next_nonce=nonces[owner]+1,balance=balances[owner],contract_limit=self.manifest["contract_limit"])
            balances[owner]-=units; balances[recipient]+=units; nonces[owner]=nonce
        self.tip=h(wire(block)).hex(); self.height+=1
        self.balances=balances; self.nonces=nonces

    def propose(self,leaders_key,transactions):
        self.guest.require("publish")
        if leaders_key.public_key().public_bytes_raw().hex()!=self.manifest["leader"]:
            raise Refused("wrong_fixture_leader")
        if type(transactions) is not list or not 1<=len(transactions)<=8 or self.height>=16:
            raise ValueError
        payload={"height":self.height+1,"previous":self.tip,"manifest":self.identity,
                 "root":merkle(transactions),"transactions":transactions}
        return {"payload":payload,"signature":sign(leaders_key,"block",payload)}


def sample(guest):
    # Fresh throwaway Ed25519 keys exist only for this invocation. No funds or external network.
    leader=Ed25519PrivateKey.generate()
    keys={x:Ed25519PrivateKey.generate() for x in ("ada","ben","cleo")}
    manifest={"ledger":DOMAIN,"leader":leader.public_key().public_bytes_raw().hex(),"contract_limit":8,
              "accounts":{x:{"balance":30 if x=="ada" else 0,"public":k.public_key().public_bytes_raw().hex()} for x,k in keys.items()}}
    source=Chain(manifest,guest)
    blocks=[]
    for i,(recipient,units) in enumerate((("ben",5),("cleo",3)),1):
        tx={"owner":"ada","recipient":recipient,"units":units,"nonce":i,"manifest":source.identity}
        block=source.propose(leader,[{"payload":tx,"signature":sign(keys["ada"],"transfer",tx)}])
        source.apply(block); blocks.append(block)
    target=Chain(manifest,guest)
    for block in blocks:
        target.apply(block)
    if source.state()!=target.state():
        raise Refused("fixture_peers_disagree")
    return {"bundle":{"manifest":manifest,"blocks":blocks},"state":target.state()}


def main(argv=None):
    parser=argparse.ArgumentParser(description="Educational local signed ledger fixture")
    parser.add_argument("--grant",action="append",choices=("publish","verify"),default=[])
    parser.add_argument("command",choices=("demo","replay"))
    args=parser.parse_args(argv)
    try:
        guest=Guest(args.grant)
        if args.command=="demo":
            out=sample(guest)
        else:
            guest.require("verify")
            raw=read(); fields(raw,"manifest","blocks")
            chain=Chain(raw["manifest"],guest)
            if type(raw["blocks"]) is not list or len(raw["blocks"])>16:
                raise ValueError
            for b in raw["blocks"]:
                chain.apply(b)
            out=chain.state()
        print(wire(out).decode()); return 0
    except Refused as exc:
        print(wire({"error":str(exc)}).decode());return 2
    except (ValueError,TypeError,KeyError,RecursionError):
        print('{"error":"invalid_fixture"}');return 2


if __name__=="__main__":
    raise SystemExit(main())
