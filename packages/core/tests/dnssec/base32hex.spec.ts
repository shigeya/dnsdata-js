// owner_hash_from_name decodes base32hex as the plain, bit by bit decoder
// below does, for well-formed and malformed text alike.

import { DNSRR_NSEC3, owner_hash_from_name } from '../../src/dnssec/nsec3';

function bit_by_bit(input: string): Uint8Array {
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
    const cleaned = input.replace(/[a-z]/g, (c) => c.toUpperCase()).replace(/=+$/, '');
    const bits: number[] = [];
    for (const c of cleaned) {
        const val = alphabet.indexOf(c);
        if (val === -1) throw new Error(`Invalid base32hex character: ${c}`);
        for (let i = 4; i >= 0; i--) bits.push((val >> i) & 1);
    }
    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = bits.slice(i * 8, i * 8 + 8).reduce((byte, bit) => (byte << 1) | bit, 0);
    }
    return bytes;
}

const outcome = (decode: () => Uint8Array): string => {
    try {
        return Buffer.from(decode()).toString('hex');
    } catch (e: unknown) {
        return `error ${e instanceof Error ? e.message : String(e)}`;
    }
};

const both = (label: string): [string, string] =>
    [outcome(() => owner_hash_from_name(`${label}.example.`)), outcome(() => bit_by_bit(label))];

// A small generator with a fixed seed, so that a failure can be repeated.
function* numbers(seed: number): Generator<number, never> {
    let x = seed;
    for (;;) {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        yield x >>> 8;
    }
}

describe('base32hex', () => {
    it('decodes the owner hash of RFC 5155 Appendix A', () => {
        const hash = DNSRR_NSEC3.compute_hash('example.', 1, 12, new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]));
        expect(owner_hash_from_name('0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.')).toEqual(hash);
    });

    it.each([
        '0', 'v', 'V', 'vv', 'VVV', 'vvvv', 'vVvVv', 'vvvvvv', 'vvvvvvv', 'vvvvvvvv', 'vvvvvvvvv',
        '=', '==', '00=', '00==', '00======', '0=0', '=00', '=0=', 'cpnmu===', 'CPNMUOJ1E8======',
        'w', 'W', 'x0', '0x', 'z', '0-', '-0', '0+', '0/', '0_', '0 ', ' 0', '0\t', '0\n', '\n', '0=\n', '@', '[', '`', '{', ':', '\0', '\x7f',
        // Letters that toUpperCase takes to ASCII ones, and some that it does not.
        '\u0131', '\u017f', '0\u01310', '0\u017f0', '\u00df', '\ufb01', '\u212a', '\u0130', '\u00e9', '\u0660', '\uff10',
        '0\u0131\u212a', '\u{1d7ce}', '0\u{1f600}0', '\ud83d', '\ude00', '\u0131=', '=\u0131',
    ])('decodes %j as before', (label) => {
        const [got, want] = both(label);
        expect(got).toBe(want);
    });

    it('decodes random text as before', () => {
        const letters = [...'0123456789abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV'];
        const others = [...letters, ...'wxyzWXYZ=-+/_ @[`{', '\u0131', '\u017f', '\u00df', '\u212a', '\u00e9', '\u{1f600}'];
        const next = numbers(5155);
        const draw = (n: number): number => next.next().value % n;
        for (let i = 0; i < 20000; i++) {
            // One in three has only letters of the alphabet, with padding.
            const from = i % 3 === 0 ? letters : others;
            const text = Array.from({ length: 1 + draw(40) }, () => from[draw(from.length)]).join('') + '='.repeat(draw(3));
            const [got, want] = both(text);
            if (got !== want) throw new Error(`${JSON.stringify(text)}: ${got}, want ${want}`);
        }
    });
});
