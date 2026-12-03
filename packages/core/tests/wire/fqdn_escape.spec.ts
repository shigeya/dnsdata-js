// UF-014: a name whose last label ends in an escaped dot (`a\.`) is
// relative; only a final dot that is not escaped makes a name absolute.
// Same cases as dnsdata-go wire/, dnssec/, dnssec/signer/, zone/ and
// resolver/memory/ fqdn_test.go.

import { build_query_with_id, parse_domain_name } from "../../src/wire/dns_wire";
import { trim_final_dot } from "../../src/wire/escape";
import { equal_canonical_names } from "../../src/dnssec/dnssec_util";
import { generate_key } from "../../src/dnssec/signer/key";
import { sign_zone } from "../../src/dnssec/signer/sign";
import { new_authority, with_zone, MemoryConfigError } from "../../src/resolver/memory";
import { Zone } from "../../src/zone/dns_zone";
import { DNSZonePresentationFormatError } from "../../src/dns_exception";

// The question name starts after the 12-octet header (RFC 1035 §4.1.1).
const QUESTION_OFFSET = 12;
const TYPE_A = 1;
const ALGO_ED25519 = 15;
const FLAGS_ZSK = 256;
const FLAGS_KSK = 257;

describe("query name ending in an escaped dot", () => {
    it.each([
        ["a\\.", "a\\.."],
        ["a\\\\.", "a\\\\."],
        ["a\\\\\\.", "a\\\\\\.."],
        ["a.", "a."],
        ["a", "a."],
    ])("%s is asked as %s", (qname, want) => {
        // Compare whole messages: a name without its root label would
        // still parse, ended by the 0x00 high octet of QTYPE.
        const msg = build_query_with_id(1, qname, TYPE_A);
        expect(Array.from(msg)).toEqual(Array.from(build_query_with_id(1, want, TYPE_A)));
        expect(parse_domain_name(msg, QUESTION_OFFSET).name).toBe(want);
    });
});

describe("trim_final_dot", () => {
    it.each([
        ["a.", "a"],
        ["a\\.", "a\\."],
        ["a\\\\.", "a\\\\"],
        ["a\\..", "a\\."],
        [".", ""],
        ["", ""],
        ["a.b", "a.b"],
        ["a.b.", "a.b"],
        ["\\\\\\..", "\\\\\\."],
    ])("%s → %s", (name, want) => {
        expect(trim_final_dot(name)).toBe(want);
    });
});

describe("equal_canonical_names with an escaped final dot", () => {
    it.each([
        ["x\\.", "x\\..", true],
        ["X\\.", "x\\..", true],
        ["x\\\\.", "x\\\\", true],
        ["x\\.", "x\\", false],
        ["x\\..", "x.", false],
    ])("%s, %s → %s", (a, b, want) => {
        expect(equal_canonical_names(a, b)).toBe(want);
    });
});

describe("signer owner and apex ending in an escaped dot", () => {
    it("rejects a key owner example\\.", () => {
        expect(() => generate_key("example\\.", ALGO_ED25519, FLAGS_ZSK)).toThrow(/not fully qualified/);
        expect(() => generate_key("example\\\\.", ALGO_ED25519, FLAGS_ZSK)).not.toThrow();
    });
    it("rejects an apex example.test\\.", () => {
        const ksk = generate_key("example.test.", ALGO_ED25519, FLAGS_KSK);
        const opts = { inception: new Date(0), expiration: new Date(1000) };
        expect(() => sign_zone(new Zone(), "example.test\\.", [ksk], opts)).toThrow(/not fully qualified/);
    });
});

describe("zone readers with a name ending in an escaped dot", () => {
    it("strict: $ORIGIN example\\. is not absolute", () => {
        const z = new Zone();
        expect(() => z.read_string_strict("$ORIGIN example\\.\n$TTL 60\nx A 192.0.2.1\n"))
            .toThrow(DNSZonePresentationFormatError);
        const ok = new Zone();
        ok.read_string_strict("$ORIGIN example\\\\.\n$TTL 60\nx A 192.0.2.1\n");
        expect(ok.find_rr("x.example\\\\.", TYPE_A)).not.toBeNull();
    });
    it("legacy: owner www.a\\. is qualified with the origin", () => {
        const z = new Zone();
        z.read_string("$ORIGIN example.com.\nwww.a\\. 3600 IN A 192.0.2.1\n");
        expect(z.find_rr("www.a\\..example.com.", TYPE_A)).not.toBeNull();
    });
});

describe("memory authority apex ending in an escaped dot", () => {
    it("rejects apex test\\.", () => {
        expect(() => new_authority(with_zone("test\\.", new Zone()))).toThrow(MemoryConfigError);
    });
});
