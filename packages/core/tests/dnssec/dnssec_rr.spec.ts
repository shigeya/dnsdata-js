// DNSSEC Resource Record tests

import { DNSKey, RRSig, DNSRR_DS, DNSRR_NSEC, DNSRR_NSEC3 } from "../../src/dnssec/dnssec_rr";
import { ResourceRecord } from "../../src/zone/dns_zone";
import { WireBuilder } from "../../src/wire/dns_wire_util";
import { rdata_to_string } from "../../src/wire/rdata_decoder";
import { DNSZonePresentationFormatError } from "../../src/dns_exception";

describe("DNSKey", () => {
    // Example DNSKEY from RFC4034 style
    const dnskey_value = "257 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==";
    const dnskey_rr = new ResourceRecord("example.net.", 3600, "IN", "DNSKEY", dnskey_value);

    it("can parse DNSKEY presentation format", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        expect(key.flags).toBe(257);
        expect(key.protocol).toBe(3);
        expect(key.algorithm).toBe(5);
        expect(key.key_data.length).toBeGreaterThan(0);
    });

    it("computes key tag correctly", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        // Key tag should be a 16-bit value
        expect(key.key_tag).toBeGreaterThan(0);
        expect(key.key_tag).toBeLessThan(65536);
    });

    it("computes key tag for algorithm 1 (RSAMD5)", () => {
        // Algorithm 1 uses last 2 bytes of key_data as key tag
        const key_data = new Uint8Array([0x01, 0x02, 0x03, 0xAB, 0xCD]);
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY", "257 3 1 AQID");
        const key = new DNSKey(rr, 257, 3, 1, key_data);
        expect(key.key_tag).toBe(0xABCD);
    });

    it("identifies KSK vs ZSK", () => {
        const ksk = new DNSKey(dnskey_rr, "257 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==");
        expect(ksk.is_zone_key()).toBe(true);
        expect(ksk.is_secure_entry_point()).toBe(true);

        const zsk_value = "256 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==";
        const zsk = new DNSKey(dnskey_rr, zsk_value);
        expect(zsk.is_zone_key()).toBe(true);
        expect(zsk.is_secure_entry_point()).toBe(false);
    });

    it("builds wire body correctly", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        const wb = new WireBuilder();
        key.get_wire_body(wb);
        const result = wb.build();
        // rdlen(2) + flags(2) + proto(1) + algo(1) + keydata
        expect(result.length).toBe(2 + 4 + key.key_data.length);
        // Check flags in wire format
        expect(result[2]).toBe(0x01); // flags high byte (257 = 0x0101)
        expect(result[3]).toBe(0x01); // flags low byte
        expect(result[4]).toBe(3);    // protocol
        expect(result[5]).toBe(5);    // algorithm
    });

    it("builds DS digest data correctly", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        const data = key.get_ds_digest_data();
        // Should start with wire-format owner name
        // example.net. = \x07example\x03net\x00
        expect(data[0]).toBe(7);  // length of "example"
        expect(data.length).toBeGreaterThan(12 + key.key_data.length);
    });

    it("can load RSA public key and verify would not crash", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        // Just verify that key loading doesn't throw
        expect(() => key.get_public_key()).not.toThrow();
    });

    it("generates ISC key base filename", () => {
        const key = new DNSKey(dnskey_rr, dnskey_value);
        const fn = key.get_isc_key_base_filename();
        expect(fn).toMatch(/^Kexample\.net\.\+005\+\d{5}$/);
    });
});

describe("RRSig", () => {
    const rrsig_value = "A 5 3 86400 20121201000000 20121101000000 12345 example.com. dGVzdHNpZ25hdHVyZQ==";
    const rrsig_rr = new ResourceRecord("www.example.com.", 86400, "IN", "RRSIG", rrsig_value);

    it("can parse RRSIG presentation format", () => {
        const sig = new RRSig(rrsig_rr, rrsig_value);
        expect(sig.type_covered).toBe(1); // A
        expect(sig.algorithm).toBe(5);
        expect(sig.labels).toBe(3);
        expect(sig.original_ttl).toBe(86400);
        expect(sig.key_tag).toBe(12345);
        expect(sig.signer).toBe("example.com.");
        expect(sig.signature.length).toBeGreaterThan(0);
    });

    it("parses datetime strings correctly", () => {
        // 20121201000000 = 2012-12-01 00:00:00 UTC
        const ts = RRSig.datetime_str_to_int("20121201000000");
        expect(ts).toBe(Math.floor(Date.UTC(2012, 11, 1, 0, 0, 0) / 1000));

        // Plain integer
        expect(RRSig.datetime_str_to_int("1354320000")).toBe(1354320000);
    });

    // A date is read only when the field, seconds since 1970 in 32 bits,
    // can hold it (RFC 4034 §3.1.5).
    it.each([
        ["19700101000000", 0], ["21060207062815", 4294967295], ["4294967295", 4294967295],
    ])("reads the date %s", (date, want) => {
        expect(new RRSig(rrsig_rr, rrsig_value.replace("20121201000000", date)).expire).toBe(want);
    });

    it.each([
        "19691231235959", "21060207062816", "21490107062816", "4294967296", "20121301000000", "20120230000000",
        "20121201240000", "00700101000000", "-1", "1354320000x", "soon",
    ])("throws for the date %s", (date) => {
        expect(() => new RRSig(rrsig_rr, rrsig_value.replace("20121201000000", date))).toThrow("RRSIG: date");
    });

    it("builds RDATA digest target (without signature)", () => {
        const sig = new RRSig(rrsig_rr, rrsig_value);
        const dt = sig.get_rdata_digest_target();
        // type_covered(2) + algo(1) + labels(1) + orig_ttl(4) + expire(4) + inception(4) + keytag(2) + signer_wire
        expect(dt[0]).toBe(0x00); // type covered high
        expect(dt[1]).toBe(0x01); // type covered low (A=1)
        expect(dt[2]).toBe(5);    // algorithm
        expect(dt[3]).toBe(3);    // labels
    });

    it("builds full wire body with rdlen", () => {
        const sig = new RRSig(rrsig_rr, rrsig_value);
        const wb = new WireBuilder();
        sig.get_wire_body(wb);
        const result = wb.build();
        // Should start with rdlen(2)
        const rdlen = (result[0] << 8) | result[1];
        expect(rdlen).toBe(result.length - 2);
    });

    it("generates value string", () => {
        const sig = new RRSig(rrsig_rr, rrsig_value);
        const vs = sig.get_value_string();
        expect(vs).toContain("A 5 3 86400");
        expect(vs).toContain("example.com.");
    });
});

describe("DNSRR_DS", () => {
    const ds_value = "12345 5 2 " + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const ds_rr = new ResourceRecord("example.com.", 3600, "IN", "DS", ds_value);

    it("can parse DS presentation format", () => {
        const ds = new DNSRR_DS(ds_rr, ds_value);
        expect(ds.key_tag).toBe(12345);
        expect(ds.algorithm).toBe(5);
        expect(ds.digest_type).toBe(2);
        expect(ds.digest.length).toBe(32); // SHA-256 = 32 bytes
    });

    it("builds wire body correctly", () => {
        const ds = new DNSRR_DS(ds_rr, ds_value);
        const wb = new WireBuilder();
        ds.get_wire_body(wb);
        const result = wb.build();
        // rdlen(2) + keytag(2) + algo(1) + digesttype(1) + digest(32)
        expect(result.length).toBe(2 + 4 + 32);
        const rdlen = (result[0] << 8) | result[1];
        expect(rdlen).toBe(4 + 32);
    });

    it("can verify a DS digest", () => {
        // Create a DNSKey, compute its DS digest, then verify
        const key_value = "257 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==";
        const key_rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY", key_value);
        const key = new DNSKey(key_rr, key_value);

        // Compute the DS digest data
        const ds_input = key.get_ds_digest_data();

        // Compute SHA-256 hash
        const crypto = require('crypto');
        const hash = crypto.createHash('sha256').update(Buffer.from(ds_input)).digest();
        const hex_digest = Buffer.from(hash).toString('hex');

        // Create a DS record with this digest
        const ds_val = `${key.key_tag} ${key.algorithm} 2 ${hex_digest}`;
        const ds = new DNSRR_DS(null as any, ds_val);
        expect(ds.verify_digest(ds_input)).toBe(true);

        // Tampered digest should fail
        const bad_ds_val = `${key.key_tag} ${key.algorithm} 2 ${"00".repeat(32)}`;
        const bad_ds = new DNSRR_DS(null as any, bad_ds_val);
        expect(bad_ds.verify_digest(ds_input)).toBe(false);
    });
});

describe("DNSKey ECDSA P-256 (algorithm 13)", () => {
    it("can parse ECDSA P-256 DNSKEY", () => {
        // Generate an EC P-256 key pair and create a DNSKEY
        const crypto = require('crypto');
        const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const jwk = publicKey.export({ format: 'jwk' } as any) as any;

        // DNSSEC stores x||y (64 bytes for P-256)
        const x = Buffer.from(jwk.x, 'base64url');
        const y = Buffer.from(jwk.y, 'base64url');
        const key_data = Buffer.concat([x, y]);
        const key_b64 = key_data.toString('base64');

        const value = `257 3 13 ${key_b64}`;
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY", value);
        const key = new DNSKey(rr, value);
        expect(key.algorithm).toBe(13);
        expect(key.key_data.length).toBe(64);
        expect(key.key_tag).toBeGreaterThan(0);
    });

    it("can load ECDSA public key and verify signature", () => {
        const crypto = require('crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const jwk = publicKey.export({ format: 'jwk' } as any) as any;

        const x = Buffer.from(jwk.x, 'base64url');
        const y = Buffer.from(jwk.y, 'base64url');
        const key_data = Buffer.concat([x, y]);
        const key_b64 = key_data.toString('base64');

        const value = `257 3 13 ${key_b64}`;
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY", value);
        const dnskey = new DNSKey(rr, value);
        dnskey.set_private_key(privateKey);

        const test_data = new Uint8Array([1, 2, 3, 4, 5]);
        const signature = dnskey.sign(test_data);
        expect(signature.length).toBe(64); // P-256: r(32) + s(32)
        expect(dnskey.verify(test_data, signature)).toBe(true);
    });
});

describe("DNSKey Ed25519 (algorithm 15)", () => {
    it("can parse Ed25519 DNSKEY and sign/verify", () => {
        const crypto = require('crypto');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
        const jwk = publicKey.export({ format: 'jwk' } as any) as any;

        // Ed25519 public key is 32 bytes raw
        const key_data = Buffer.from(jwk.x, 'base64url');
        expect(key_data.length).toBe(32);
        const key_b64 = key_data.toString('base64');

        const value = `257 3 15 ${key_b64}`;
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY", value);
        const dnskey = new DNSKey(rr, value);
        expect(dnskey.algorithm).toBe(15);
        expect(dnskey.key_data.length).toBe(32);

        dnskey.set_private_key(privateKey);

        const test_data = new Uint8Array([1, 2, 3, 4, 5]);
        const signature = dnskey.sign(test_data);
        expect(signature.length).toBe(64); // Ed25519 signature is 64 bytes
        expect(dnskey.verify(test_data, signature)).toBe(true);
    });
});

describe("DNSRR_NSEC", () => {
    it("can parse NSEC presentation format", () => {
        const nsec = new DNSRR_NSEC(null as any, "host.example.com. A MX RRSIG NSEC");
        expect(nsec.next_domain).toBe("host.example.com.");
        expect(nsec.covers_type(1)).toBe(true);   // A
        expect(nsec.covers_type(15)).toBe(true);   // MX
        expect(nsec.covers_type(46)).toBe(true);   // RRSIG
        expect(nsec.covers_type(47)).toBe(true);   // NSEC
        expect(nsec.covers_type(28)).toBe(false);  // AAAA not covered
    });

    // As dnsdata-go and dnsdata-rs read it. RFC 4034 §4.1.2 has no zone
    // publish one, but one that is signed says what it says.
    it("reads one without types", () => {
        const nsec = new DNSRR_NSEC(null, "host.example.com.");
        expect([nsec.next_domain, nsec.covered_types, nsec.type_bitmap.length]).toEqual(["host.example.com.", [], 0]);
        const wb = new WireBuilder();
        nsec.get_wire_body(wb);
        const rdata = wb.build().subarray(2);
        expect(rdata_to_string(rdata, 47, rdata, 0)).toBe("host.example.com.");
    });

    it("does not read an empty value", () => {
        for (const value of ["", " ", "\t"]) {
            expect(() => new DNSRR_NSEC(null, value)).toThrow(DNSZonePresentationFormatError);
        }
    });

    // A type whose name is not read is left out of the bitmap. None is lost
    // on the way from the wire: a type without a name is TYPE<n>.
    it("has every type that the bitmap received has", () => {
        const next = Uint8Array.of(1, 0x62, 0); // b.
        const lost: number[] = [];
        for (let type = 0; type <= 0xffff; type++) {
            const bitmap = DNSRR_NSEC.encode_type_bitmap([type]);
            const rdata = Uint8Array.of(...next, ...bitmap);
            const nsec = new DNSRR_NSEC(null, rdata_to_string(rdata, 47, rdata, 0));
            if (nsec.covered_types.length !== 1 || !nsec.covers_type(type)) lost.push(type);
        }
        expect(lost).toEqual([]);
    });

    it("encodes and decodes type bitmap correctly", () => {
        const types = [1, 15, 46, 47]; // A, MX, RRSIG, NSEC
        const bitmap = DNSRR_NSEC.encode_type_bitmap(types);
        const decoded = DNSRR_NSEC.decode_type_bitmap(bitmap);
        expect(decoded).toEqual(types);
    });

    // RFC 4034 §4.1.2: the windows in order, each as long as its last type
    // needs.
    it("encodes types in any order, in several windows", () => {
        const types = [1234, 47, 1, 255, 47, 256, 1];
        const bitmap = DNSRR_NSEC.encode_type_bitmap(types);
        const zeros = (n: number): number[] => Array(n).fill(0);
        expect([...bitmap]).toEqual([
            0, 32, 0x40, ...zeros(4), 0x01, ...zeros(25), 0x01,
            1, 1, 0x80,
            4, 27, ...zeros(26), 0x20,
        ]);
        expect(types).toEqual([1234, 47, 1, 255, 47, 256, 1]);
        expect(DNSRR_NSEC.encode_type_bitmap([])).toEqual(new Uint8Array(0));
    });

    it("builds wire body correctly", () => {
        const nsec = new DNSRR_NSEC(null as any, "b.example.com. A NS SOA");
        const wb = new WireBuilder();
        nsec.get_wire_body(wb);
        const result = wb.build();
        // Should start with rdlength
        const rdlen = (result[0] << 8) | result[1];
        expect(rdlen).toBe(result.length - 2);
    });
});

describe("DNSRR_NSEC3", () => {
    it("can parse NSEC3 presentation format", () => {
        const nsec3 = new DNSRR_NSEC3(null as any, "1 0 10 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG");
        expect(nsec3.hash_algorithm).toBe(1);
        expect(nsec3.flags).toBe(0);
        expect(nsec3.iterations).toBe(10);
        expect(nsec3.salt.length).toBe(2);
        expect(nsec3.salt[0]).toBe(0xaa);
        expect(nsec3.salt[1]).toBe(0xbb);
        expect(nsec3.covers_type(1)).toBe(true);   // A
        expect(nsec3.covers_type(46)).toBe(true);   // RRSIG
    });

    it("handles empty salt", () => {
        const nsec3 = new DNSRR_NSEC3(null as any, "1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A");
        expect(nsec3.salt.length).toBe(0);
        expect(nsec3.iterations).toBe(0);
    });

    it("computes NSEC3 hash", () => {
        // Test with known values: SHA-1 hash of "example" with no iterations and empty salt
        const hash = DNSRR_NSEC3.compute_hash("example.", 1, 0, new Uint8Array(0));
        expect(hash.length).toBe(20); // SHA-1 produces 20 bytes
    });

    it("builds wire body correctly", () => {
        const nsec3 = new DNSRR_NSEC3(null as any, "1 0 10 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A NS");
        const wb = new WireBuilder();
        nsec3.get_wire_body(wb);
        const result = wb.build();
        const rdlen = (result[0] << 8) | result[1];
        expect(rdlen).toBe(result.length - 2);
    });
});

describe("Handler registration", () => {
    it("ResourceRecord.get_handler() returns DNSKey for DNSKEY records", () => {
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DNSKEY",
            "257 3 5 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==");
        const handler = rr.get_handler();
        expect(handler).toBeInstanceOf(DNSKey);
    });

    it("ResourceRecord.get_handler() returns RRSig for RRSIG records", () => {
        const rr = new ResourceRecord("www.example.com.", 86400, "IN", "RRSIG",
            "A 5 3 86400 20121201000000 20121101000000 12345 example.com. dGVzdHNpZ25hdHVyZQ==");
        const handler = rr.get_handler();
        expect(handler).toBeInstanceOf(RRSig);
    });

    it("ResourceRecord.get_handler() returns DNSRR_DS for DS records", () => {
        const rr = new ResourceRecord("example.com.", 3600, "IN", "DS",
            "12345 5 2 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789");
        const handler = rr.get_handler();
        expect(handler).toBeInstanceOf(DNSRR_DS);
    });
});
