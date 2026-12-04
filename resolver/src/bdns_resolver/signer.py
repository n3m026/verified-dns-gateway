"""Online DNSSEC signing for the managed zone (G-17).

The resolver is authoritative for the zone and builds every answer on the fly from verified
chain state, so it signs on the fly too (as large DNS providers do):

- one combined key (flags 257, SEP) per zone, Ed25519 (algorithm 15) or ECDSA P-256 (13),
  loaded from a PEM file; `bdns-resolver --print-ds` prints the DS record for the parent zone
  or for a validator's trust anchor;
- answer and authority RRsets are signed when the query sets the DO bit;
- authenticated denial uses Compact Denial of Existence (RFC 9824): a single NSEC at the query
  name whose "next name" is the immediate successor (\\000.qname), so no zone walking is
  possible and nothing needs to be pre-computed. Non-existent names get NOERROR with the NXNAME
  pseudo-type in the bitmap.

Trust: validators trust these signatures because they trust the key, i.e. the resolver
operator. Chain-level trust (the EIP-1186 proofs) ends at the resolver; DNSSEC carries the
resolver's verdict to clients over any transport and lets a parent zone delegate to it.
"""

from __future__ import annotations

import time
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

#: Types listed in a NODATA NSEC bitmap besides those known to exist. Validators that cache NSEC
#: aggressively (RFC 8198) may only deny types NOT in the bitmap, so listing the common types
#: (minus the one being denied) prevents wrongly denying a type the name actually has.
_COMMON_TYPES = ("A", "NS", "CNAME", "MX", "TXT", "AAAA", "SRV", "DS", "SSHFP", "TLSA",
                 "SVCB", "HTTPS", "CAA")

#: Signatures are valid from 1 hour ago (clock skew) for 2 days.
INCEPTION_SLACK = 3600
VALIDITY = 2 * 86400


class ZoneSigner:
    def __init__(self, zone: dns.name.Name, private_key, dnskey_ttl: int = 3600, clock=time.time):
        if isinstance(private_key, ed25519.Ed25519PrivateKey):
            self.algorithm = dns.dnssec.Algorithm.ED25519
        elif isinstance(private_key, ec.EllipticCurvePrivateKey) and isinstance(
            private_key.curve, ec.SECP256R1
        ):
            self.algorithm = dns.dnssec.Algorithm.ECDSAP256SHA256
        else:
            raise ValueError("zone key must be Ed25519 or ECDSA P-256")
        self.zone = zone
        self._key = private_key
        self._clock = clock
        self.dnskey = dns.dnssec.make_dnskey(private_key.public_key(), self.algorithm, flags=257)
        self.dnskey_rrset = dns.rrset.from_rdata(zone, dnskey_ttl, self.dnskey)
        self.key_tag = dns.dnssec.key_id(self.dnskey)

    @classmethod
    def from_pem(cls, zone: dns.name.Name, path: str | Path) -> ZoneSigner:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        return cls(zone, key)

    @staticmethod
    def generate_pem(path: str | Path) -> None:
        """Write a new Ed25519 zone key (PKCS#8 PEM, mode 0600)."""
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        p = Path(path)
        p.write_bytes(pem)
        p.chmod(0o600)

    def ds(self, digest: str = "SHA256") -> dns.rdata.Rdata:
        return dns.dnssec.make_ds(self.zone, self.dnskey, digest)

    def sign(self, rrset: dns.rrset.RRset) -> dns.rrset.RRset:
        now = int(self._clock())
        rrsig = dns.dnssec.sign(
            rrset,
            self._key,
            self.zone,
            self.dnskey,
            inception=now - INCEPTION_SLACK,
            expiration=now + VALIDITY,
        )
        return dns.rrset.from_rdata(rrset.name, rrset.ttl, rrsig)

    def nsec(self, owner: dns.name.Name, ttl: int, present: list[str], *, nxname: bool = False,
             deny: int | None = None) -> dns.rrset.RRset:
        """Compact-denial NSEC at `owner`: next name = \\000.owner (its immediate successor).

        nxname=True: the name does not exist (bitmap RRSIG NSEC NXNAME).
        Otherwise NODATA for `deny`: bitmap = present types + common types - deny.
        """
        nxt = dns.name.Name((b"\x00",) + owner.labels)
        if nxname:
            types = {"RRSIG", "NSEC", "NXNAME"}
        else:
            types = set(present) | set(_COMMON_TYPES) | {"RRSIG", "NSEC"}
            if deny is not None:
                types.discard(dns.rdatatype.to_text(deny))
        ordered = sorted(types, key=dns.rdatatype.from_text)
        rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NSEC, f"{nxt} {' '.join(ordered)}")
        return dns.rrset.from_rdata(owner, ttl, rd)
