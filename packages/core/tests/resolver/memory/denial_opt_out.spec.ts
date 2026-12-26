// What an Opt-Out NSEC3 proves (RFC 5155 §6, §8.6, §8.9, §9.2).
// Ports dnsdata-go `resolver/memory/denial_proof_test.go`.

import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../../src/dnssec/handlers';
import { nsec3_candidates } from '../../../src/verifier/negative';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { Registry } from '../../../src/zone/registry';
import {
    MODES, OPT_OUT_KIND, REJECTED, Script, T, build_denial_zones, denials, outcome, relabelled, run_script,
} from './denial_helpers';

// The only flag defined is Opt-Out (RFC 5155 §3.1.2.1, §8.2).
it.each([[0, 1], [1, 1], [2, 0], [3, 0]])('an NSEC3 with Flags %i gives %i candidates', (flags, want) => {
    const zone = new DNSSecZone();
    const registry = new Registry();
    register_dnssec_handlers_into(registry);
    zone.set_registry(registry);
    zone.add_rr(new ResourceRecord('0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.test.', 3600, 'IN', 'NSEC3',
        `1 ${flags} 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A RRSIG`));
    expect(nsec3_candidates(zone)).toHaveLength(want);
});

// A zone changing its NSEC3 parameters has two chains, and only one may
// have the Opt-Out flag. The other proves that a name does not exist,
// whichever record comes first.
it.each(MODES)('uses an NSEC3 without Opt-Out before one with it, cutDiscovery %s', async (mode) => {
    const plain = build_denial_zones({ name: 'salted', nsec3: { salt: new Uint8Array([0xab]) }, optOut: false });
    const opt_out = build_denial_zones(OPT_OUT_KIND);
    for (const zones of [[opt_out, plain], [plain, opt_out]]) {
        // Without DS answers, which put the NSEC3 of plain first.
        const res = await run_script(plain, mode,
            { qname: 'nope.test.', qtype: 'A', records: zones.flatMap(denials), dsRecords: [] });
        expect(outcome(res)).toBe('secure-nxdomain');
    }
});

describe.each(MODES)('Opt-Out spans, cutDiscovery %s', (mode) => {
    const w = build_denial_zones(OPT_OUT_KIND);
    const all = denials(w);

    // An Opt-Out NSEC3 shows a possible unsigned delegation only at the
    // next closer name of a closest encloser that is itself proven. Names
    // below a signed delegation, or below a DNAME, are not made Insecure by
    // a record of the parent that happens to cover their hash. The answer
    // is unsigned data; every denial record of test. comes with the DS
    // answers, with the answer, or with both.
    it.each(['www.child.test.', 'a.b.child.test.', 'www.s.deep.test.', 'www.d.test.'])(
        'does not make %s Insecure', async (qname) => {
            const forged = new ResourceRecord(qname, 60, 'IN', 'A', '203.0.113.66');
            const answers: ReadonlyArray<Pick<Script, 'records' | 'dsRecords'>> = [
                { records: [forged], dsRecords: all },
                { records: [forged, ...all], dsRecords: [] },
                { records: [forged, ...all], dsRecords: all },
                { records: all, dsRecords: all },
            ];
            for (const answer of answers) {
                const res = await run_script(w, mode, { qname, qtype: 'A', ...answer });
                expect(outcome(res)).toMatch(REJECTED);
            }
        });

    // An unsigned delegation is Insecure with the whole proof only: the
    // NSEC3 matching the closest encloser test. and the one covering the
    // next closer name u.test. (RFC 5155 §7.2.4, §8.9).
    it('needs the NSEC3 of the closest encloser', async () => {
        const forged = new ResourceRecord('u.test.', 60, 'IN', 'A', '203.0.113.66');
        const { records } = await w.auth.query('u.test.', T('DS'));
        const apex = records.find((rr) => rr.type === T('NSEC3') && rr.value.includes(' SOA '))?.label;
        expect(apex).toBeDefined();
        const incomplete = records.filter((rr) => rr.label !== apex);
        const run = async (proof: ResourceRecord[]): Promise<string> => outcome(await run_script(w, mode,
            { qname: 'u.test.', qtype: 'A', records: [forged, ...proof], dsRecords: proof }));
        expect(await run([...records])).toBe('insecure opt-out u.test.');
        expect(await run(incomplete)).toMatch(REJECTED);
    });

    // When the NSEC3 that covers the next closer name has the Opt-Out
    // flag, an unsigned delegation may be there, so neither a wildcard
    // answer nor a denial is Secure, also when the DS answers do not carry
    // the NSEC3.
    it.each([
        ['wildcard at an unsigned delegation', 'u.w.test.', 'A', '*.w.test.', 'u.w.test.'],
        ['wildcard below an unsigned delegation', 'a.u.w.test.', 'A', '*.w.test.', 'u.w.test.'],
        ['wildcard at a name that does not exist', 'q.w.test.', 'A', '*.w.test.', 'q.w.test.'],
        ['wildcard CNAME', 'q.wc.test.', 'CNAME', '*.wc.test.', 'q.wc.test.'],
        ['NXDOMAIN at an unsigned delegation', 'u.test.', 'A', '', 'u.test.'],
        ['NXDOMAIN below an unsigned delegation', 'a.v.vent.test.', 'A', '', 'vent.test.'],
        ['wildcard NODATA at an unsigned delegation', 'u.w.test.', 'MX', '', 'u.w.test.'],
    ])('gives Insecure for a %s', async (_what, qname, rrtype, wildcard, at) => {
        const wild = wildcard === '' ? { rrset: [], sigs: [] } : relabelled(w, wildcard, rrtype, qname);
        const res = await run_script(w, mode, {
            qname, qtype: rrtype === 'CNAME' ? 'A' : rrtype,
            records: [...wild.rrset, ...wild.sigs, ...all], dsRecords: [],
        });
        expect(outcome(res)).toBe(`insecure opt-out ${at}`);
        expect([res.answer, res.wildcard, res.aliases]).toEqual([undefined, undefined, undefined]);
    });
});
