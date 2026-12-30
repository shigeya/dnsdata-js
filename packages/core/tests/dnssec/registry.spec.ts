// DNSSecZone and the DNSSEC handler set with a caller-owned Registry.
// Ports dnsdata-go `dnssec/registry_test.go`.

import { KeyVerifyMode, DNSSecZone } from '../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../src/dnssec/handlers';
import { StringToRRType } from '../../src/types/dns_type_table';
import { DNSZonePresentationFormatError, DNSZoneRDataFormatError } from '../../src/dns_exception';
import { rdata_to_string } from '../../src/wire/rdata_decoder';
import { WireBuilder } from '../../src/wire/dns_wire_util';
import { ResourceRecord } from '../../src/zone/dns_zone';
import { Registry, default_registry } from '../../src/zone/registry';
import { CHILD_ADDR, TYPE_A, add_signed, make_zone } from '../verifier/key_auth_fixtures';

const LEAF = 'www.reg.example.';

// UF-013: RDATA with an empty key, digest or next hashed owner never
// encodes to an empty RDATA. Each handler rejects the value and the
// error reaches the caller (a factory throws, it does not return null);
// nothing is written. dnsdata-go `dnssec/handlers_test.go::
// TestWireBody_EmptyKeyDigestOrHashIsAnError` reads the same RDATA.
describe('get_wire_body of an empty key, digest or next hashed owner', () => {
    const rejects: Array<[string, string, string, string]> = [
        ['DNSKEY without key', 'DNSKEY', '0101030d', '257 3 13 '],
        ['CDNSKEY without key', 'CDNSKEY', '0101030d', '257 3 13 '],
        ['DS without digest', 'DS', '30390d02', '12345 13 2 '],
        ['CDS without digest', 'CDS', '30390d02', '12345 13 2 '],
        ['NSEC3 without next hashed owner', 'NSEC3', '010000000000', '1 0 0 - '],
    ];
    const read_value = (type: string, hex: string): string => {
        const rdata = Uint8Array.from(Buffer.from(hex, 'hex'));
        return rdata_to_string(rdata, StringToRRType(type), rdata, 0);
    };
    const dnssec_registry = (): Registry => {
        const registry = new Registry();
        register_dnssec_handlers_into(registry);
        return registry;
    };

    it.each(rejects)('%s is an error', (_name, type, hex, want_value) => {
        const value = read_value(type, hex);
        expect(value).toBe(want_value);

        const rr = new ResourceRecord('example.com.', 3600, 'IN', type, value);
        const b = new WireBuilder();
        // The value is malformed RDATA (UF-063); building the handler itself
        // says that its text is.
        expect(() => rr.get_wire_body(b, dnssec_registry())).toThrow(DNSZoneRDataFormatError);
        expect(b.length).toBe(0);
        expect(() => rr.get_handler(dnssec_registry())).toThrow(DNSZonePresentationFormatError);
    });
});

describe('register_dnssec_handlers_into', () => {
    it('installs the DNSSEC set only', () => {
        const registry = new Registry();
        register_dnssec_handlers_into(registry);
        for (const t of ['DNSKEY', 'CDNSKEY', 'RRSIG', 'DS', 'CDS', 'NSEC', 'NSEC3', 'NSEC3PARAM']) {
            expect([t, registry.lookup(StringToRRType(t)) !== undefined]).toEqual([t, true]);
        }
        expect(registry.lookup(StringToRRType('TLSA'))).toBeUndefined();
    });
});

describe('DNSSecZone registry', () => {
    it('resolves handlers through the registry it was given', () => {
        const setup = make_zone('reg.example.');
        add_signed(setup.zone, LEAF, CHILD_ADDR, setup.ksk);
        const z = setup.zone;

        z.set_registry(new Registry());
        expect(z.find_rrsigs(LEAF, TYPE_A)).toHaveLength(0);
        expect(z.verify_rrset(LEAF, TYPE_A, KeyVerifyMode.None)).toBe(false);

        const registry = new Registry();
        register_dnssec_handlers_into(registry);
        z.set_registry(registry);
        expect(z.get_registry()).toBe(registry);
        expect(z.verify_rrset(LEAF, TYPE_A, KeyVerifyMode.None)).toBe(true);
    });

    it('defaults to the default registry', () => {
        const z = new DNSSecZone();
        expect(z.get_registry()).toBe(default_registry());
        z.set_registry(new Registry());
        z.set_registry(null);
        expect(z.get_registry()).toBe(default_registry());
    });
});
