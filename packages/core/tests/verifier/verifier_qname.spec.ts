// A name without a wire form is an error before any query.
// Ports dnsdata-go `verifier/coverage_test.go` TestValidate_InvalidQName.

import { Verifier } from '../../src/verifier';
import { VerifierInvalidQNameError } from '../../src/verifier/errors';

it.each([
    '', 'a..example.com.', '.example.com.', 'example.com..', 'b\u00fccher.example.', 'a\\999.example.',
    `${'a'.repeat(64)}.example.`, 'a.'.repeat(128),
])('validate refuses %j', async (qname) => {
    const query = jest.fn();
    const v = new Verifier({ resolver: { query } });

    await expect(v.validate(qname, 1)).rejects.toThrow(VerifierInvalidQNameError);

    expect(query).not.toHaveBeenCalled();
});
