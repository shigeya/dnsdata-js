// VerifierOptions.now has to return a valid Date: validate() rejects with a
// TypeError otherwise (dnsdata-go UF-042).

import { Verdict } from '../../src/verifier';
import { LEAF_NAME, NOW, TYPE_A, new_verifier, three_level_chain, trust_anchor_for } from './key_auth_fixtures';

const INVALID = new Date(NaN);

describe('VerifierOptions.now', () => {
    it.each([
        ['an invalid Date', () => INVALID],
        ['no Date', () => undefined as unknown as Date],
    ])('rejects with a TypeError before any query when it returns %s', async (_name, now) => {
        const c = three_level_chain();
        const query = jest.spyOn(c.resolver, 'query');
        await expect(new_verifier(c.resolver, c.root.ksk, { now }).validate(LEAF_NAME, TYPE_A))
            .rejects.toBeInstanceOf(TypeError);
        expect(query).not.toHaveBeenCalled();
    });

    it('rejects also when no signature would be checked', async () => {
        const c = three_level_chain();
        const opts = { now: () => INVALID, trustAnchors: trust_anchor_for(c.com.ksk) };
        await expect(new_verifier(c.resolver, c.root.ksk, opts).validate(LEAF_NAME, TYPE_A))
            .rejects.toBeInstanceOf(TypeError);
    });

    it('rejects when a later call returns an invalid Date', async () => {
        const c = three_level_chain();
        let calls = 0;
        const counted = await new_verifier(c.resolver, c.root.ksk, { now: () => { calls++; return NOW; } })
            .validate(LEAF_NAME, TYPE_A);
        expect(counted.verdict).toBe(Verdict.Secure);

        expect(calls).toBeGreaterThan(1);
        for (let valid = 1; valid < calls; valid++) {
            let left = valid;
            const now = (): Date => (left-- > 0 ? NOW : INVALID);
            await expect(new_verifier(c.resolver, c.root.ksk, { now }).validate(LEAF_NAME, TYPE_A))
                .rejects.toBeInstanceOf(TypeError);
        }
    });
});
