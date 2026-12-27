// An NSEC relabelled from a wildcard's own name verifies like any wildcard
// expansion, but it says nothing about the name it was put at (RFC 4035
// §5.3.4, §5.4). Used at or around www.w.test., which exists, it must not
// prove NODATA, NXDOMAIN or a wildcard answer.
// Ports dnsdata-go `resolver/memory/denial_proof_test.go`.

import { DNSKey, DNSRR_NSEC3 } from '../../../src/dnssec/dnssec_rr';
import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../../src/dnssec/handlers';
import * as signer from '../../../src/dnssec/signer';
import { SigChecker } from '../../../src/verifier/sig_checks';
import { base32hex_encode } from '../../../src/wire/rdata_decoder';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { Registry } from '../../../src/zone/registry';
import {
    MODES, NSEC3_KIND, NSEC_KIND, REJECTED, T, build_denial_zones, denials, outcome, relabelled, run_script,
} from './denial_helpers';
import { fixedKey } from './helpers';
import { record, relabel, signed_by } from './record_helpers';

const UNSUPPORTED_ALGORITHM = 200;

// A denial record whose signature cannot be checked is not used; the
// lookup does not throw.
it('takes a check that cannot be carried out as not verified', () => {
    const key = new DNSKey(null, 256, 3, UNSUPPORTED_ALGORITHM, new Uint8Array([1, 2, 3, 4]));
    const registry = new Registry();
    register_dnssec_handlers_into(registry);
    const zone = new DNSSecZone();
    zone.set_registry(registry);
    const add = (type: string, value: string): void => {
        zone.add_rr(new ResourceRecord('test.', 3600, 'IN', type, value));
    };
    add('DNSKEY', `256 3 ${UNSUPPORTED_ALGORITHM} AQIDBA==`);
    add('NSEC', 'a.test. NS SOA RRSIG NSEC DNSKEY');
    add('RRSIG', `NSEC ${UNSUPPORTED_ALGORITHM} 1 3600 20300101000000 20200101000000 ${key.key_tag} test. AQIDBA==`);
    expect(() => zone.verify_rrset('test.', T('NSEC'))).toThrow('unsupported algorithm');
    expect(new SigChecker().verifies_in(zone, 'test.', 'test.', T('NSEC'))).toBe(false);
});

// The same for an NSEC3. No signer makes one at a wildcard, so this one is
// signed by hand with the zone's key. It lists only MX at www.test., which
// has an A as well.
it.each(MODES)('an NSEC3 expanded from a wildcard denies nothing, cutDiscovery %s', async (mode) => {
    const w = build_denial_zones(NSEC3_KIND);
    const next = base32hex_encode(DNSRR_NSEC3.compute_hash('www.test.', 1, 0, new Uint8Array(0)));
    const made = record('*.test.', 'NSEC3', `1 0 0 - ${next} MX RRSIG`);
    const sig = signed_by(fixedKey('test.', 'test-ksk', signer.FlagsKSK), 'test.', [made]);
    const at = `${next.toLowerCase()}.test.`;
    // Without DS answers, which carry the zone's own NSEC3 at that hash.
    const res = await run_script(w, mode,
        { qname: 'www.test.', qtype: 'A', records: [relabel(made, at), relabel(sig, at)], dsRecords: [] });
    expect(outcome(res)).toMatch(REJECTED);
});

describe.each(MODES)('an NSEC expanded from a wildcard, cutDiscovery %s', (mode) => {
    const w = build_denial_zones(NSEC_KIND);
    const signed = (owner: string, rrtype: string, as_name: string): ResourceRecord[] => {
        const { rrset, sigs } = relabelled(w, owner, rrtype, as_name);
        return [...rrset, ...sigs];
    };
    const wild = signed('*.w.test.', 'A', 'www.w.test.');
    const covering = signed('*.w.test.', 'NSEC', 'v.w.test.');

    it.each([
        ['NODATA', 'MX', signed('*.w.test.', 'NSEC', 'www.w.test.')],
        ['NXDOMAIN', 'A', covering],
        ['a wildcard answer', 'A', [...wild, ...covering]],
        ['a wildcard answer next to every denial', 'A', [...wild, ...covering, ...denials(w)]],
    ])('does not prove %s', async (_what, qtype, records) => {
        const res = await run_script(w, mode, { qname: 'www.w.test.', qtype, records, dsRecords: [] });
        expect(outcome(res)).toMatch(REJECTED);
    });
});
