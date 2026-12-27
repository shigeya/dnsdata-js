// Which records form an RRset: those of one owner name, however each spells
// it, and one type, in the order they were added.

import { ResourceRecord, Zone } from '../../src/zone/dns_zone';

const IN = 1;
const CH = 3;
const A = 1;
const TXT = 16;

const zone_of = (records: readonly ResourceRecord[]): Zone => {
    const z = new Zone();
    for (const rr of records) expect(z.add_rr(rr)).toBe(rr);
    return z;
};

const a = (label: string, i: number, rrclass = IN): ResourceRecord =>
    new ResourceRecord(label, 300, rrclass, A, `192.0.2.${i}`);

describe('Zone.add_rr', () => {
    it('puts all spellings of a name into one RRset', () => {
        const spellings = ['www.example.', 'WWW.example.', '\\119ww.example.', 'www.example', 'www.example.', 'www.example.',
            'wWw.EXAMPLE', '\\w\\w\\w.example.', 'www.example.'];
        const records = spellings.map((label, i) => a(label, i));
        const z = zone_of(records);
        for (const name of spellings) expect(z.find_rrset(name, A)).toEqual(records);
        expect(z.find_rrset('www.example.', A).map((rr) => rr.label)).toEqual(spellings);
        expect(z.all_records()).toEqual(records);
    });

    it('keeps the records of another name or type apart', () => {
        const names = ['a.example.', 'b.example.', 'A.example.', 'a.example', '\\097.example.', 'a\\.example.', 'example.', '.'];
        const records = [0, 1, 2].flatMap((round) => names.flatMap((label, i) => [
            a(label, 10 * round + i),
            new ResourceRecord(label, 300, IN, TXT, `"${round} ${i}"`),
            new ResourceRecord(label, 300, IN, TXT, `"${round} ${i} again"`),
        ]));
        const z = zone_of(records);
        const same = ['a.example.', 'A.example.', 'a.example', '\\097.example.'];
        for (const names_of_one of [same, ['b.example.'], ['a\\.example.'], ['example.'], ['.']]) {
            for (const type of [A, TXT]) {
                const want = records.filter((rr) => rr.type === type && names_of_one.includes(rr.label));
                expect(z.find_rrset(names_of_one[0], type)).toEqual(want);
            }
        }
        expect(z.all_records()).toHaveLength(records.length);
    });

    // As in dnsdata-go: whether an RRset may have two is for the caller.
    it('does not look at the class', () => {
        const records = [a('www.example.', 1), a('www.example.', 1, CH), a('WWW.example.', 2, CH), a('www.example.', 2)];
        const z = zone_of(records);
        expect(z.find_rrset('www.example.', A)).toEqual(records);
        expect(z.find_rrset('www.example.', A).map((rr) => rr.rrclass)).toEqual([IN, CH, CH, IN]);
    });

    it('goes by the label a record has when it is added', () => {
        const z = zone_of([a('a.example.', 1)]);
        const list = z.find_rrset('a.example.', A);
        z.add_rr(a('a.example.', 2));
        expect(list).toHaveLength(2);
        expect(z.find_rr('A.example.', A)).toBe(list[0]);
        z.add_rr(a('b.example.', 3));
        z.add_rr(a('a.example.', 4));
        expect(z.find_rrset('a.example.', A).map((rr) => rr.value)).toEqual(['192.0.2.1', '192.0.2.2', '192.0.2.4']);
    });
});
