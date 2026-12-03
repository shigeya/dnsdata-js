// UF-014: names are presented with the RFC 1035 §5.1 escapes and read
// with them, so every label octet survives decode → encode. Same cases
// as dnsdata-go wire/escape_test.go.

import {
    domain_name2wire,
    domain_name2wire_preserve_case,
    parse_domain_name,
    wire2domain_name,
} from "../../src/wire/dns_wire";
import {
    split_labels,
    unescape_label,
    is_fully_qualified,
} from "../../src/wire/escape";
import { DNSWireBadEscapeError, DNSWireError } from "../../src/dns_exception";

const PRINTABLE_MIN = 0x21;
const PRINTABLE_MAX = 0x7e;

describe("parse_domain_name / wire2domain_name escape special octets", () => {
    it.each([
        [0x2e, "a\\.b."],
        [0x5c, "a\\\\b."],
        [0x20, "a\\032b."],
        [0x09, "a\\009b."],
        [0x00, "a\\000b."],
        [0x7f, "a\\127b."],
        [0x80, "a\\128b."],
        [0xa0, "a\\160b."],
        [0xff, "a\\255b."],
        [0x2d, "a-b."],
        [0x2a, "a*b."],
        [0x3b, "a;b."],
    ])("octet 0x%s", (octet, want) => {
        const msg = new Uint8Array([3, 0x61, octet, 0x62, 0]);
        expect(parse_domain_name(msg, 0).name).toBe(want);
        expect(wire2domain_name(msg)).toBe(want);
    });
});

describe("every octet round-trips", () => {
    it("decodes to printable ASCII and encodes back to the same wire", () => {
        for (let o = 0; o < 256; o++) {
            const msg = new Uint8Array([3, 0x61, o, 0x62, 0]);
            const name = parse_domain_name(msg, 0).name;
            for (let k = 0; k < name.length; k++) {
                const c = name.charCodeAt(k);
                expect(c >= PRINTABLE_MIN && c <= PRINTABLE_MAX).toBe(true);
            }
            expect(Array.from(domain_name2wire_preserve_case(name))).toEqual(Array.from(msg));
        }
    });
});

describe("domain_name2wire reads escapes", () => {
    it.each([
        ["a\\.b.", [3, 0x61, 0x2e, 0x62, 0]],
        ["a\\\\b.", [3, 0x61, 0x5c, 0x62, 0]],
        ["a\\032b.c.", [3, 0x61, 0x20, 0x62, 1, 0x63, 0]],
        ["\\065.", [1, 0x61, 0]], // lowercased after decoding
        ["a\\;b.", [3, 0x61, 0x3b, 0x62, 0]],
        ["a\\.", [2, 0x61, 0x2e]], // an escaped dot does not make the name absolute
    ])("%s", (name, want) => {
        expect(Array.from(domain_name2wire(name))).toEqual(want);
    });

    it.each(["a\\256.", "a\\", "a\\12", "a\\1b."])("rejects the bad escape in %s", (name) => {
        expect(() => domain_name2wire(name)).toThrow(DNSWireBadEscapeError);
    });

    it("counts the label length in octets", () => {
        expect(() => domain_name2wire("\\000".repeat(63) + ".")).not.toThrow();
        expect(() => domain_name2wire("\\000".repeat(64) + ".")).toThrow(DNSWireError);
    });
});

describe("split_labels", () => {
    it.each([
        [".", []],
        ["", []],
        ["example.com.", ["example", "com"]],
        ["example.com", ["example", "com"]],
        ["a\\.b.c.", ["a\\.b", "c"]],
        ["a\\\\.b.", ["a\\\\", "b"]],
        ["a\\.", ["a\\."]],
        ["a\\046b.", ["a\\046b"]],
    ])("%s", (name, want) => {
        expect(split_labels(name)).toEqual(want);
    });
});

describe("is_fully_qualified", () => {
    it.each([
        [".", true], ["a.", true], ["a\\\\.", true], ["a\\\\\\.", false],
        ["a\\.", false], ["a", false], ["", false],
    ])("%s → %s", (name, want) => {
        expect(is_fully_qualified(name)).toBe(want);
    });
});

describe("unescape_label", () => {
    it("reads \\X and \\DDD", () => {
        expect(unescape_label("a\\.b\\032\\\\")).toBe("a.b \\");
    });
    it("rejects a short \\DDD", () => {
        expect(() => unescape_label("a\\9")).toThrow(DNSWireBadEscapeError);
    });
});
