// Which digests of a trust anchor are read: hexadecimal in either case, which
// white space may split, and nothing else, as in dnsdata-go and dnsdata-rs.
// They are written by hand, so the reason names one that is not read.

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
        ['one digit more', `${digest}0`],
        ['other text after it', `${digest}zz`],
        ['0x in front', `0x${digest}`],
    ])('is not read with %s', async (_what, text) => {
        const res = await with_digests(text);
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.reasonCode).toBe(ReasonCode.TrustAnchorMismatch);
        expect(res.bogusReason).toContain(`key tag ${good.ds[0].keyTag} is not hexadecimal`);
        // Another anchor still counts.
        expect((await with_digests(text, digest)).verdict).toBe(Verdict.Secure);
        expect((await with_digests(digest, text)).verdict).toBe(Verdict.Secure);
    });

    const head = digest.slice(0, 9);
    const tail = digest.slice(9);

    // White space is allowed within the digest (RFC 4034 §5.3).
    it.each([
        `${head} ${tail}`, `${head}    ${tail}`, `${head}\t${tail}`, `${head}\n${tail}`, `${head}\r\n${tail}`,
        `${head}\n\t\t  ${tail}`, ` ${digest}`, `${digest} `, `${digest}\n`, `\r\n\t${digest}\r\n`,
    ])('is read with white space: %j', async (text) => {
        expect((await with_digests(text)).verdict).toBe(Verdict.Secure);
    });

    it.each([
        `${digest} 0`, `${head} zz ${tail}`, `${head}:${tail}`, `${head}\v${tail}`, `${head}\u00a0${tail}`, `( ${digest} )`,
    ])('is not read with white space and something else: %j', async (text) => {
        const res = await with_digests(text);
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.bogusReason).toBe('verifier: root KSK does not match any trust anchor; ' +
            `the digest of the anchor with key tag ${good.ds[0].keyTag} is not hexadecimal: "${text}"`);
    });

    it.each(['', ' ', '\r\n\t'])('may not be empty: %j', async (text) => {
        const res = await with_digests(text);
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.reasonCode).toBe(ReasonCode.TrustAnchorMismatch);
        expect(res.bogusReason).toBe('verifier: root KSK does not match any trust anchor; ' +
            `the digest of the anchor with key tag ${good.ds[0].keyTag} is empty`);
        expect((await with_digests(text, digest)).verdict).toBe(Verdict.Secure);
        expect((await with_digests(digest, text)).verdict).toBe(Verdict.Secure);
    });

    it('is not looked for without an anchor', async () => {
        const res = await with_digests();
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.reasonCode).toBe(ReasonCode.TrustAnchorMismatch);
        expect(res.bogusReason).toBe('no trust anchors configured');
    });

    // One that is read but is not the digest, however it begins.
    it.each([2, 20, 62])('does not match when only its first %i digits are there', async (n) => {
        const res = await with_digests(digest.slice(0, n));
        expect(res.verdict).toBe(Verdict.Bogus);
        expect(res.bogusReason).toBe('verifier: root KSK does not match any trust anchor');
    });
});
