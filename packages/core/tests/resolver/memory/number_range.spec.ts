// A number a field cannot hold, equal to the signed one in the bits that
// it can, is not read as either of the two. Each number in the DNSSEC
// records of the answers is raised in turn.
// Ports TestSignedAnswer_NumbersOutOfRange of dnsdata-go
// `resolver/memory/answer_signed_test.go`.

import { Authority } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { CutDiscovery } from '../../../src/verifier/cut';
import { VerifierError } from '../../../src/verifier/errors';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { DENIAL_KINDS, MODES, REJECTED, SignedTest, T, build_denial_zones, outcome, validate } from './denial_helpers';
import { relabel } from './record_helpers';

const QUESTIONS: ReadonlyArray<readonly [string, string]> = [
    ['www.test.', 'A'], ['www.test.', 'TXT'], ['nope.test.', 'A'], ['q.w.test.', 'A'],
    ['www.child.test.', 'A'], ['u.test.', 'A'], ['child.test.', 'DNSKEY'],
];
const RRTYPES = ['RRSIG', 'DS', 'DNSKEY', 'NSEC3'];
const FIELDS = 7; // of an RRSIG, the most numbers a record has next to each other
const MORE = [2 ** 8, 2 ** 16, 2 ** 32];

// Raise is what to add to one field of every record of a type, in the
// place of the record or, with added, next to it.
interface Raise {
    readonly rrtype: string;
    readonly field: number;
    readonly more: number;
    readonly added: boolean;
}

const RAISES: readonly Raise[] = RRTYPES.flatMap((rrtype) =>
    [...Array(FIELDS).keys()].flatMap((field) =>
        MORE.flatMap((more) => [false, true].map((added) => ({ rrtype, field, more, added })))));

// Raised answers as the authority does, with the numbers raised.
class Raised implements Resolver {
    constructor(private readonly auth: Authority, private readonly by: Raise) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.auth.query(name, qtype, signal);
        return { ...resp, records: resp.records.flatMap((rr) => this.raised(rr)) };
    }

    private raised(rr: ResourceRecord): ResourceRecord[] {
        const words = rr.value.split(/\s+/);
        const { rrtype, field, more, added } = this.by;
        if (rr.type !== T(rrtype) || !/^\d{1,10}$/.test(words[field] ?? '')) return [rr];
        const value = words.map((word, i) => (i === field ? String(Number(word) + more) : word)).join(' ');
        const raised = new ResourceRecord(rr.label, rr.ttl, rr.rrclass, rr.type, value);
        return added ? [relabel(rr, rr.label), raised] : [raised];
    }
}

function answer_text(res: Result): string {
    return JSON.stringify([outcome(res), res.answer ?? null]);
}

// run validates with the numbers raised. An RRset that does not encode is
// a VerifierError, which counts as rejected; no other error may come out.
async function run(w: SignedTest, mode: CutDiscovery, by: Raise, qname: string, qtype: string): Promise<string> {
    try {
        const res = await validate(w, new Raised(w.auth, by), mode, qname, qtype);
        return REJECTED.test(outcome(res)) ? '' : answer_text(res);
    } catch (e: unknown) {
        if (e instanceof VerifierError) return '';
        throw e;
    }
}

describe.each(DENIAL_KINDS)('numbers out of range, $name', (kind) => {
    const w = build_denial_zones(kind);

    describe.each(MODES)('cutDiscovery %s', (mode) => {
        it.each(QUESTIONS)('%s %s', async (qname, qtype) => {
            const want = answer_text(await validate(w, w.auth, mode, qname, qtype));
            const failures: string[] = [];
            for (const by of RAISES) {
                const got = await run(w, mode, by, qname, qtype);
                if (got !== '' && got !== want) failures.push(`${JSON.stringify(by)}: ${got}, want ${want}`);
            }
            expect(failures).toEqual([]);
        });
    });
});
