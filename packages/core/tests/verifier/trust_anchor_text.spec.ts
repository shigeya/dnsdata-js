// Which digests of a trust anchor are read: hexadecimal in either case and
// nothing else, as in dnsdata-go and dnsdata-rs. They are written by hand, so
// the reason names one that is not read.

import { ReasonCode } from '../../src/verifier/reason';
import { Result } from '../../src/verifier/result';
import { Verdict } from '../../src/verifier/verdict';
import { LEAF_NAME, new_verifier, three_level_chain, trust_anchor_for } from './key_auth_fixtures';

const TYPE_A = 1;

describe('the digest of a trust anchor', () => {
    const chain = three_level_chain();
    const good = trust_anchor_for(chain.root.ksk);
    const digest = good.ds[0].digest;
    const with_digests = (...digests: string[]): Promise<Result> => new_verifier(chain.resolver, chain.root.ksk, {
        trustAnchors: { ...good, ds: digests.map((d) => ({ ...good.ds[0], digest: d })) },
    }).validate(LEAF_NAME, TYPE_A);

    it.each([['capitals', digest.toUpperCase()], ['small letters', digest.toLowerCase()]])('is read in %s', async (_what, text) => {
        expect((await with_digests(text)).verdict).toBe(Verdict.Secure);
    });

    it.each([
        ['a space in it', `${digest.slice(0, 8)} ${digest.slice(8)}`],
        ['a space after it', `${digest} `],
        ['a newline after it', `${digest}\n`],
        ['one digit more', `${digest}0`],
        ['other text after it', `${digest}zz`],
        ['0x in front', `0x${digest}`],
        ['nothing in it', ' '],
    ])('is not read with %s', async (_what, text) => {
        const res = await with_digests(text);
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.reasonCode).toBe(ReasonCode.TrustAnchorMismatch);
        expect(res.bogusReason).toContain(`key tag ${good.ds[0].keyTag} is not hexadecimal`);
        // Another anchor still counts.
        expect((await with_digests(text, digest)).verdict).toBe(Verdict.Secure);
        expect((await with_digests(digest, text)).verdict).toBe(Verdict.Secure);
    });

    // One that is read but is not the digest, however it begins.
    it.each([0, 2, 20, 62])('does not match when only its first %i digits are there', async (n) => {
        const res = await with_digests(digest.slice(0, n));
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.bogusReason).toBe('root KSK does not match any configured trust anchor');
    });
});
