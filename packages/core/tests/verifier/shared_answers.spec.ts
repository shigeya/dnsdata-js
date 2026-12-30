// tests/testdata/verifier_answers.json holds the answers of whole
// resolutions with the outcome each has to have, shared byte for byte with
// dnsdata-go, which makes it, and dnsdata-rs.

import * as fs from 'fs';
import * as path from 'path';
import type { ResolverResponse } from '../../src/resolver/response';
import { StringToRRType } from '../../src/types/dns_type_table';
import { type CutDiscovery, Verifier } from '../../src/verifier';
import { ResourceRecord } from '../../src/zone/dns_zone';

interface AnswerRecord { name: string; ttl: number; class: number; type: string; value: string }

interface AnswersCase {
    name: string;
    now: number; // the clock, in Unix seconds
    anchors: { keyTag: number; algorithm: number; digestType: number; digest: string }[];
    qname: string;
    qtype: string;
    responses: { name: string; type: string; records: AnswerRecord[] | null }[]; // any other lookup has no records
    want: {
        verdict: string;
        reasonCode?: string;
        ttls?: number[];
        negativeTtl?: number;
        negativeReason?: string;
    };
}

const file = path.join(__dirname, '..', 'testdata', 'verifier_answers.json');
const { cases } = JSON.parse(fs.readFileSync(file, 'utf8')) as { cases: AnswersCase[] };

// The kinds of cases that the next changes are for.
const TO_COME = ['time', 'ttl', 'nsec', 'nsec3', 'order', 'bitmap'];

const is_decided = (c: AnswersCase): boolean => !TO_COME.includes(c.name.split(':')[0]);

function verifier_of(c: AnswersCase, cutDiscovery: CutDiscovery): Verifier {
    const answers = new Map(c.responses.map((r) => [`${r.name} ${StringToRRType(r.type)}`, r.records ?? []]));
    const query = (name: string, qtype: number): Promise<ResolverResponse> => {
        const records = answers.get(`${name.toLowerCase()} ${qtype}`) ?? [];
        return Promise.resolve({
            rcode: 0,
            ad: false,
            records: records.map((r) => new ResourceRecord(r.name, r.ttl, r.class, r.type, r.value)),
        });
    };
    return new Verifier({
        resolver: { query },
        trustAnchors: { lastUpdated: '', source: 'test', ds: c.anchors, dnskeys: [] },
        now: () => new Date(c.now * 1000),
        cutDiscovery,
    });
}

describe.each<CutDiscovery>(['label', 'signer'])('shared answers, cuts by %s', (mode) => {
    it.each(cases.filter(is_decided).map((c) => [c.name, c] as const))('%s', async (_name, c) => {
        const { verdict, reasonCode, answer, negativeSoa, negativeReason } =
            await verifier_of(c, mode).validate(c.qname, StringToRRType(c.qtype));

        expect({ verdict: String(verdict), reasonCode }).toEqual({ verdict: c.want.verdict, reasonCode: c.want.reasonCode });
        if (c.want.ttls !== undefined) expect(answer?.records.map((r) => r.ttl)).toEqual(c.want.ttls);
        if (c.want.negativeTtl !== undefined) expect(negativeSoa?.negativeTtl).toBe(c.want.negativeTtl);
        if (c.want.negativeReason !== undefined) expect(negativeReason).toBe(c.want.negativeReason);
    });
});
