// RFC 3597 generic RDATA and the shared RDATA round-trip vectors.
// Ports dnsdata-go zone/roundtrip_test.go. Handlers are registered by
// tests/jest.setup.ts.

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import {
    ResourceRecord,
    new_resource_record_from_rdata,
} from "../../src/zone/dns_zone";
import { parse_generic_rdata } from "../../src/zone/generic";
import { rdata_to_string, format_generic_rdata } from "../../src/wire/rdata_decoder";
import { WireBuilder } from "../../src/wire/dns_wire_util";
import { DNSRR_TLSA } from "../../src/zone/rr/dane_rr";
import { DNSRR_SVCB } from "../../src/zone/rr/svcb_rr";
import { DNSKey } from "../../src/dnssec/dnssec_rr";
import { DNSSecZone } from "../../src/dnssec/dnssec_zone";
import { DNSZonePresentationFormatError, DNSZoneRDataFormatError } from "../../src/dns_exception";

const CLASS_IN = 1;
const TYPE_A = 1;
const TYPE_TXT = 16;
const TYPE_CAA = 257;
const TYPE_RRSIG = 46;
const TYPE_DNSKEY = 48;
const TYPE_HTTPS = 65;
const TYPE_PRIVATE = 65400;
const SVC_KEY_ALPN = 1;

interface RDataVector {
    name: string;
    type: number;
    rdata: string;
}

function load_rdata_vectors(): RDataVector[] {
    const file = path.join(__dirname, '..', 'testdata', 'rdata_roundtrip.json');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8')) as { vectors: RDataVector[] };
    return doc.vectors;
}

function hex_bytes(s: string): Uint8Array {
    return new Uint8Array(Buffer.from(s, 'hex'));
}

function to_hex(b: Uint8Array): string {
    return Buffer.from(b).toString('hex');
}

// Returns the RDATA octets (without RDLENGTH) of rr.
function wire_body_of(rr: ResourceRecord): Uint8Array {
    const builder = new WireBuilder();
    rr.get_wire_body(builder);
    const out = builder.build();
    expect(out.length).toBeGreaterThanOrEqual(2);
    expect((out[0] << 8) | out[1]).toBe(out.length - 2);
    return out.subarray(2);
}

// C-2 acceptance property: wire -> rdata_to_string -> ResourceRecord ->
// get_wire_body reproduces the RDATA, and so does the RFC 3597 generic
// form of the same octets.
describe("RDATA round trip", () => {
    const vectors = load_rdata_vectors();

    it("loads all shared vectors", () => {
        expect(vectors.length).toBe(48);
    });

    // Same bytes and expected strings as dnsdata-go
    // TestRDataToString_CharacterStringEscapes (RFC 1035 §5.1 \DDD).
    it.each([
        ["TXT", TYPE_TXT, "074101ff0a7fc3a9", '"A\\001\\255\\010\\127' + "c3a9" + '"'],
        ["CAA", TYPE_CAA, "000569737375656361c3a9225cff", '0 issue "ca' + "c3a9" + '\\"\\\\\\255"'],
    ])("presents %s escapes as dnsdata-go does", (_name, type, hex, want) => {
        const rdata = hex_bytes(hex);
        const expected = want.replace("c3a9", Buffer.from("c3a9", "hex").toString("utf8"));
        expect(rdata_to_string(rdata, type, rdata, 0)).toBe(expected);
    });

    // Same bytes and expected string as dnsdata-go
    // TestRDataToString_TXTUTF8: UTF-8 passes through, BOM included.
    it("presents UTF-8 TXT as dnsdata-go does", () => {
        const utf8 = (h: string): string => Buffer.from(h, 'hex').toString('utf8');
        const rdata = hex_bytes("09636166c3a920e29c9304efbbbf41");
        expect(rdata_to_string(rdata, TYPE_TXT, rdata, 0))
            .toBe(`"${utf8("636166c3a920e29c93")}" "${utf8("efbbbf41")}"`);
    });

    it.each(vectors.map(v => [v.name, v] as [string, RDataVector]))("%s", (_name, v) => {
        const rdata = hex_bytes(v.rdata);
        const pres = rdata_to_string(rdata, v.type, rdata, 0);
        for (const value of [pres, format_generic_rdata(rdata)]) {
            const rr = new ResourceRecord("example.com.", 300, CLASS_IN, v.type, value);
            expect({ value, wire: to_hex(wire_body_of(rr)) }).toEqual({ value, wire: v.rdata });
        }
    });
});

// The shared vectors of values in a spelling that rdata_to_string does not
// write.
describe("RDATA from text", () => {
    interface TextVector { type: number; text: string; rdata: string }
    const file = path.join(__dirname, '..', 'testdata', 'rdata_from_text.json');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8')) as {
        vectors: TextVector[]; malformed: Omit<TextVector, 'rdata'>[];
    };

    it.each(doc.vectors.map((v) => [v.type, v.text, v.rdata] as const))("type %i %s", (type, text, rdata) => {
        const rr = new ResourceRecord("example.com.", 300, CLASS_IN, type, text);
        expect(to_hex(wire_body_of(rr))).toBe(rdata);
    });

    it.each(doc.malformed.map((v) => [v.type, v.text] as const))("type %i %s is malformed", (type, text) => {
        const rr = new ResourceRecord("example.com.", 300, CLASS_IN, type, text);
        // UF-063: malformed RDATA, but for the text of the generic form.
        const want = text.startsWith("\\#") ? DNSZonePresentationFormatError : DNSZoneRDataFormatError;
        expect(() => rr.get_wire_body(new WireBuilder())).toThrow(want);
        expect(() => rr.get_wire_body(new WireBuilder())).toThrow(/Presentation format error|is not|empty label|invalid (IPv4 address|IPv6 address|hex|presentation)/);
    });
});

describe("parse_generic_rdata", () => {
    const ok: Array<[string, string]> = [
        ["\\# 4 0a000001", "0a000001"],
        ["\\# 4 0a00 0001", "0a000001"],
        ["\\# 0", ""],
    ];
    it.each(ok)("%s", (input, want) => {
        const got = parse_generic_rdata(input);
        expect(got).not.toBeNull();
        expect(to_hex(got!)).toBe(want);
    });

    const bad = ["\\# 3 0a000001", "\\# 4 0a0000zz", "\\#", "\\# x 00", "\\# 70000 00"];
    it.each(bad)("%s is an error", (input) => {
        expect(() => parse_generic_rdata(input)).toThrow(DNSZonePresentationFormatError);
    });

    it.each(["10.0.0.1", "\"\\# 4 0a000001\""])("%s is not generic", (input) => {
        expect(parse_generic_rdata(input)).toBeNull();
    });
});

describe("get_wire_body generic", () => {
    it("rejects a length mismatch", () => {
        const rr = new ResourceRecord("x.example.", 60, "IN", "TYPE65400", "\\# 5 00");
        expect(() => rr.get_wire_body(new WireBuilder())).toThrow(DNSZonePresentationFormatError);
    });
});

describe("get_handler from generic", () => {
    it("decodes TLSA", () => {
        const rr = new ResourceRecord("_443._tcp.example.", 60, "IN", "TLSA", "\\# 5 030101abcd");
        const h = rr.get_handler();
        expect(h).toBeInstanceOf(DNSRR_TLSA);
        const tlsa = h as DNSRR_TLSA;
        expect(tlsa.usage).toBe(3);
        expect(tlsa.selector).toBe(1);
        expect(tlsa.matching_type).toBe(1);
        expect(to_hex(tlsa.certificate_association_data)).toBe("abcd");
    });

    it("decodes SVCB / HTTPS", () => {
        const rr = new_resource_record_from_rdata("example.", 60, CLASS_IN, TYPE_HTTPS,
            hex_bytes("00010000010003026832"));
        const h = rr.get_handler();
        expect(h).toBeInstanceOf(DNSRR_SVCB);
        const svcb = h as DNSRR_SVCB;
        expect(svcb.priority).toBe(1);
        expect(svcb.target).toBe(".");
        expect(svcb.params.length).toBe(1);
        expect(svcb.params[0].key).toBe(SVC_KEY_ALPN);
    });

    it("decodes DNSKEY", () => {
        const rr = new_resource_record_from_rdata("example.", 60, CLASS_IN, TYPE_DNSKEY,
            hex_bytes("0101030d00010203"));
        expect(rr.get_handler()).toBeInstanceOf(DNSKey);
    });

    it("returns null for octets that do not decode", () => {
        const rr = new ResourceRecord("_443._tcp.example.", 60, "IN", "TLSA", "\\# 2 0301");
        expect(rr.get_handler()).toBeNull();
    });

    // clone() re-parses the presentation the handler was built from, not
    // the record's generic value.
    it.each(load_rdata_vectors().map(v => [v.name, v] as [string, RDataVector]))("clones %s", (_name, v) => {
        const rr = new ResourceRecord("example.com.", 300, CLASS_IN, v.type, format_generic_rdata(hex_bytes(v.rdata)));
        const h = rr.get_handler();
        if (h === null) return;
        const c = h.clone();
        expect(c).toBeInstanceOf(h.constructor);
        const want = new WireBuilder();
        h.get_wire_body(want);
        const got = new WireBuilder();
        c.get_wire_body(got);
        expect(to_hex(got.build())).toBe(to_hex(want.build()));
    });
});

describe("txt_strings", () => {
    it("reads generic and presentation values alike", () => {
        const generic = new_resource_record_from_rdata("example.", 60, CLASS_IN, TYPE_TXT,
            hex_bytes("0568656c6c6f00"));
        const pres = new ResourceRecord("example.", 60, "IN", "TXT", "\"hello\" \"\"");
        for (const rr of [generic, pres]) {
            expect(rr.txt_strings()).toEqual(["hello", ""]);
        }
    });

    // Generic and presentation values of the shared vector alike.
    it("keeps a BOM", () => {
        const rdata = hex_bytes("09636166c3a920e29c9304efbbbf41");
        for (const value of [format_generic_rdata(rdata), rdata_to_string(rdata, TYPE_TXT, rdata, 0)]) {
            const [, bom] = new ResourceRecord("example.", 60, CLASS_IN, TYPE_TXT, value).txt_strings();
            expect(to_hex(Buffer.from(bom, 'utf8'))).toBe("efbbbf41");
        }
    });

    it("rejects a non-TXT record", () => {
        const a = new ResourceRecord("example.", 60, "IN", "A", "192.0.2.1");
        expect(() => a.txt_strings()).toThrow();
    });

    // Same value as dnsdata-go TestTXTStringsEscapes: \DDD is one octet,
    // \X is X, in quoted strings and bare tokens; above 255 is an error.
    it("reads RFC 1035 escapes", () => {
        const rr = new ResourceRecord("example.", 60, "IN", "TXT", '"\\065\\"x\\255" b\\032c');
        expect(to_hex(wire_body_of(rr))).toBe("04412278ff03622063");
        expect(rr.txt_strings()).toEqual(['A"x' + String.fromCharCode(0xfffd), "b c"]);
        const over = new ResourceRecord("example.", 60, "IN", "TXT", '"\\256"');
        expect(() => over.txt_strings()).toThrow(DNSZoneRDataFormatError);
        expect(() => over.get_wire_body(new WireBuilder())).toThrow(DNSZoneRDataFormatError);
    });

    it("rejects a truncated character-string", () => {
        const bad = new_resource_record_from_rdata("example.", 60, CLASS_IN, TYPE_TXT, hex_bytes("05ab"));
        expect(() => bad.txt_strings()).toThrow();
    });
});

describe("new_resource_record_from_rdata", () => {
    it("rejects RDATA over 65535 octets", () => {
        expect(() => new_resource_record_from_rdata("x.", 0, CLASS_IN, TYPE_PRIVATE, new Uint8Array(0x10000)))
            .toThrow();
    });
});

describe("to_string", () => {
    it("prints unknown type and class generically", () => {
        const rr = new ResourceRecord("x.example.", 60, "CLASS65280", "TYPE65400", "\\# 0");
        expect(rr.to_string()).toBe("x.example. 60 CLASS65280 TYPE65400 \\# 0");
    });
});

// sign_rr / verify_rrset on an RRset of a type without a mnemonic, and
// on an RRSIG held in generic form.
describe("DNSSecZone with an unknown type", () => {
    function signed_zone(): { zone: DNSSecZone; rrsig: ResourceRecord } {
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
        const jwk = publicKey.export({ format: 'jwk' });
        const key_b64 = Buffer.from(jwk.x as string, 'base64url').toString('base64');

        const zone = new DNSSecZone();
        zone.add_rr(new_resource_record_from_rdata("example.com.", 3600, CLASS_IN, TYPE_PRIVATE,
            hex_bytes("030101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")));
        zone.add_rr_from_parts("example.com.", 3600, "IN", "DNSKEY", `257 3 15 ${key_b64}`);
        const dnskey = zone.find_rr("example.com.", TYPE_DNSKEY)!.get_handler() as DNSKey;
        dnskey.set_private_key(privateKey);

        const rrsig = zone.sign_rr("example.com.", 3600, TYPE_PRIVATE, dnskey, 1000000000, 2000000000);
        expect(rrsig).not.toBeNull();
        return { zone, rrsig: rrsig! };
    }

    it("signs and verifies", () => {
        const { zone, rrsig } = signed_zone();
        expect(rrsig.value.startsWith("TYPE65400 15 ")).toBe(true);
        zone.add_rr(rrsig);
        expect(zone.verify_rrset("example.com.", TYPE_PRIVATE)).toBe(true);
    });

    it("verifies with the RRSIG in generic form", () => {
        const { zone, rrsig } = signed_zone();
        const generic = new_resource_record_from_rdata(rrsig.label, rrsig.ttl, CLASS_IN, TYPE_RRSIG,
            wire_body_of(rrsig));
        zone.add_rr(generic);
        expect(zone.verify_rrset("example.com.", TYPE_PRIVATE)).toBe(true);
        expect(zone.verify_rrset("example.com.", TYPE_A)).toBe(false);
    });
});
