# Changelog

All notable changes to dnsdata-js are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/).

Version numbers track the
[shigeya/dnsdata-go](https://github.com/shigeya/dnsdata-go) sibling
release that this codebase has reached parity with — both repos are
co-developed under the model described in
[docs/SIBLING.md](docs/SIBLING.md), and aligning the numbers keeps the
"is your TS verifier as featureful as the Go one of the same
version?" question answerable at a glance.

## [0.25.1] — 2026-12-31

Released together with dnsdata-go and dnsdata-rs 0.25.1. It is about records in
presentation form that the three did not read alike. **Some values are refused that were read: look
for them in your zones before you upgrade, the list is below.**
The validation of answers is that of 0.25.0. It is no security release.

The numbers UF-NNN are those of the
[catalogue in dnsdata-go](https://github.com/shigeya/dnsdata-go/blob/main/UPSTREAM_FEEDBACK.md).

### Changed: look at these before you upgrade

- **Some values in presentation form are refused that were read** (UF-075), as in
  dnsdata-go and dnsdata-rs. `get_wire_body` and `read_string_strict` throw for them,
  and `get_handler` can as well. No value is read as another one. Received records
  and their validation are not concerned.
  - A HINFO or NAPTR record with a character-string of more than 255 octets. RDATA
    that does not decode was written for it.
  - An EUI48 or EUI64 record with an octet that is not two hexadecimal digits, as
    in `0-00-5e-00-53-2a` (RFC 7043).
  - An SSHFP, TLSA or SMIMEA record without a fingerprint or data.
  - An NS, CNAME, PTR or DNAME record with an empty value.
  - A NAPTR record with a line end between its strings that is not in parentheses.
- An unknown type in a CSYNC or RRSIG record is a `DNSZoneRDataFormatError` of
  `get_wire_body`; it was an `UnknownRRTypeError`. dnsdata-js has always refused
  it; dnsdata-go and dnsdata-rs do so in CSYNC from 0.25.1 (UF-076).

### Fixed

- White space in front of the value of an SSHFP, TLSA or SMIMEA record is skipped,
  and such a record in parentheses over several lines is read in a file with CR LF
  (UF-075).

## [0.25.0] — 2026-12-31

Released together with dnsdata-go and dnsdata-rs 0.25.0. The three read and write the text of
records in the same way, use DoH in the same way, and look at more of what RFC
4034 and RFC 4035 have on the records of a proof. It is no security release: no
false answer was Secure. **One change gives another value without an error, the
first below: look for it in your zones before you upgrade.**
Some input is refused that was not, hence a minor release.

The numbers UF-NNN are those of the
[catalogue in dnsdata-go](https://github.com/shigeya/dnsdata-go/blob/main/UPSTREAM_FEEDBACK.md).

### Changed: look at these before you upgrade

- **The value of a numbered SvcParamKey is text, no longer hexadecimal**
  (UF-058), as RFC 9460 §2.1 has it. **`key667=ab` in a zone was the octet 0xab
  and is now the two octets of `ab`, without an error.** Write `key667=\171`
  for the former, and expect text when you read such a value of a received SVCB
  or HTTPS record. Keys with a name (`alpn`, `port`, `ech`, …) and the
  validation of answers are not concerned.
- **A value that cannot be encoded is a `DNSZoneRDataFormatError`** (UF-063),
  as in dnsdata-go and dnsdata-rs. `get_wire_body`, and the `cause` of a
  `DNSZoneParseError`, had a `DNSZonePresentationFormatError`, or a
  `DNSWireError` for a malformed name in the RDATA. Only code that looks at
  those classes has to be changed; `DNSZoneParseError` and the base class
  `DNSZoneException` are the same. A handler built directly and `get_handler`
  throw what they did.
- `records_canonical` and `print_canonical` throw for a record of a type
  without an encoder whose RDATA is known only as text; two of them were taken
  for one (UF-059). Register the handlers of the types
  (`registerAllHandlers()`), or write the RDATA in generic form (`\#`).
- Text that a record or a name cannot hold is an error, where it was changed or
  cut before: malformed hexadecimal and base64 in TLSA, SMIMEA, SSHFP, CERT,
  OPENPGPKEY and SVCB records (UF-054), numbers out of range (UF-049), a name
  with an empty label or a character outside ASCII and a CAA tag with one
  (UF-051), `192.0.2.01` in an A record or an `ipv4hint` and an IPv4-mapped
  address in an `ipv6hint` (UF-052), and sizes above 90,000,000.00 m in a LOC record
  (UF-050). `validate` throws `VerifierInvalidQNameError` for such a name, and
  for one of more than 255 octets, before any query. `read_string_strict`
  refuses an unknown type in the type list of an NSEC or NSEC3 record (UF-061).
- `parseRootAnchors` refuses a member that the format does not have, and a value
  of another type or out of range (UF-066).
- Five texts of `bogusReason` are those of dnsdata-go now, and the members of a
  Result are in its order, so that `JSON.stringify` gives the same text
  (UF-064). Use `reasonCode` to tell the reasons apart.
- A change to `BUILTIN_ROOT_ANCHORS` has no effect on a `Verifier` any more
  (UF-065). Pass the anchors to it; `builtinRootAnchors()` returns a copy to
  start from.

### Changed: validation

No answer that was not validated before is Secure now, but for a signature
whose period includes the year 2106. Some records that a zone should not have
are not used any more.

- Only records of class IN are used (UF-069). **A resolver of your own that
  does not set the class of its records has to set it (1).** `find_rrsigs` does
  not return an RRSIG of another class than the RRset.
- The times of a signature are compared as serial numbers (UF-070, RFC 4034
  §3.1.5). One that expires more than 2^31 seconds (68 years) from now is
  Bogus, `sig-expired`.
- `ttl` and `negativeTtl` in a Result can be smaller: the TTL of the RRSIG
  limits them as well (UF-071, RFC 4035 §5.3.3).
- An NSEC3 whose owner or next hash is malformed takes no part in a proof, and
  a delegation with a CNAME is not proven to have no DS. `proves_no_ds` returns
  false when CNAME is listed, and `nsec3_candidates` has a second argument, the
  name of the zone, that can be left out (UF-072).
- Where a zone has signed NSEC or NSEC3 records that contradict each other, the
  outcome does not depend on their order (UF-073).
- The bits of NSEC and RRSIG in an NSEC are not looked at (UF-074, RFC 4035
  §5.4): `proves_no_data` of an NSEC returns false for both types.

### Fixed

- **The deadline and the signal of a DoH query hold until the body has been
  read** (UF-045). They were let go once the header had arrived, so a provider
  that stopped there was waited for without limit.
- The Content-Type of a DoH response is compared as a media type: in any case,
  and as a whole (UF-046).
- `read_string` reads a text with CR LF line ends, of which it read nothing
  (UF-047), relative names under `$ORIGIN .` (UF-053), and what follows a line
  that is no record, at which it threw (UF-048).
- An escaped comma in an `alpn` value is read, and names such as `constructor`
  are not taken for the name of an SvcParamKey or of a CERT type (UF-058).
- A LOC record with the half of a centimetre south, west or below is rounded as
  in dnsdata-go (UF-050).
- A received CAA record with a tag that is not plain text is presented in
  generic form, which reads back (UF-051).
- `$ORIGIN`, the `-type` of `dnsview` and the type given to `dnsdata` take ASCII
  letters only (UF-062). `dnsview` reads `-cd=1` and `-timeout .5s` (UF-067).
- `Zone.print(0)` prints every type (UF-068).

### Documentation

- For the browser, use the WebAssembly module of
  [dnsdata-rs](https://github.com/shigeya/dnsdata-rs); this package needs the
  `crypto` module of Node.

## [0.24.0] — 2026-12-29

A security release, together with dnsdata-go and dnsdata-rs: a key that its
zone has revoked was still used to verify the zone's data. **Every earlier version is affected;
please upgrade.** The security advisory of this repository describes who is
affected and how. Some answers get a different verdict (see Security,
Changed and Fixed), hence a minor release.

### Security

- **A revoked DNSKEY is not used** (dnsdata-go UF-041): a key with the REVOKE
  flag verifies no signature (RFC 5011 §2.1). Affects every version through
  v0.23.0.
- **A `now` that returns an invalid `Date` is an error** (UF-042). It turned
  the check of the validity period off. Affects v0.7.0 through v0.23.0. See
  Changed.
- **A DS RRset expanded from a wildcard needs its proof** (UF-043), as every
  other RRset does (RFC 4035 §5.3.4). Only a zone with a DS at a wildcard is
  concerned. Affects every version through v0.23.0.

### Changed

- `Verifier.validate()` rejects with a `TypeError`, before any query, when
  `VerifierOptions.now` returns an invalid `Date`; the signature checks of a
  `DNSSecZone` with such a clock (`set_clock`) throw it. Without a `now`, or
  with one that returns valid dates, nothing changes.

### Fixed

- A signature over RP, NAPTR, AFSDB and other types without a decoder
  verifies when a name in the RDATA has uppercase letters (UF-036).
- An IPv6 address that ends in an IPv4 one is read, and some malformed ones,
  such as one with two `::`, are not (UF-037).
- The algorithm of a DNSKEY, RRSIG or DS given as text may be its mnemonic
  (UF-038).
- `txt_strings` keeps a BOM when the value is in generic form (UF-039).
- The time `Zone.read_string` takes grows with the length of a large zone
  text, and no faster (UF-044).
- An NSEC3 whose next hash is not base32hex throws a
  `DNSZonePresentationFormatError`, as other malformed records do, and not a
  plain `Error`.

## [0.23.0] — 2026-12-28

### Added

- **Signatures that verified can be remembered across `validate()` calls**
  (dnsdata-go UP-027), for validating a number of names one after another.
  Each chain is walked from the root, so the signatures of the root and the
  top-level domains were computed again for every name. Create a
  `VerifiedSignatures`, give it to the verifiers
  (`VerifierOptions.verifiedSignatures`) or to a `DNSSecZone`
  (`set_verified_signatures`), and drop it when the names are done. The
  public-key computation for a signature it holds is skipped, and nothing
  else: validity windows, signers, keys and DS records are checked each time,
  and the signature counts toward the limit on signature checks. A `Result`
  is therefore the same with and without it, whatever was validated before.
  It holds signatures that verified only, at most 4,096. One of more than 512
  octets, or by a key of more than 1,027, the most that DNSSEC allows, is
  computed each time, with the same outcome; so is one under a key of a class
  derived from `DNSKey`, which a registry can give. Without the option
  nothing changes.

## [0.22.0] — 2026-12-27

A security release, together with dnsdata-go and dnsdata-rs: DNS responses
made for the purpose could keep a CPU busy for seconds, or for minutes, in one
validation, and the whole process with it. No false verdict came from it.
**Every earlier version is affected; please upgrade.** The security advisory
of this repository describes who is affected and how. Some answers get a
different verdict (see Security, Fixed and Changed), hence a minor release.

### Security

- **The NSEC3 records of a response could keep a CPU busy for seconds or
  more** (dnsdata-go UF-026). Before a signature was checked, the verifier
  hashed every ancestor of the name for each of them, up to 65,535 times over.
  Two limits now apply. An NSEC3 with more than 50 iterations is not used in a
  proof (RFC 9276 §3.2; zones should use 0): in a zone with more, a denial or
  a wildcard answer is Indeterminate or Bogus, and so is an answer from an
  unsigned zone delegated from it; other signed answers stay Secure. And one
  `validate` computes at most 3,000 NSEC3 hashes, more than the answers of
  signed zones need; past that it uses no NSEC3 in a proof, with the same
  outcomes. Affects v0.4.0 through v0.21.0.
- **The keys and signatures of a zone could keep a CPU busy for minutes**
  (dnsdata-go UF-027). Key tags are not unique, and every signature was
  checked under every key with its tag, again for each step of the walk. One
  `validate` now makes at most 3,000 signature checks, more than the answers
  of signed zones need; past that the verdict is Bogus, with the new reason
  code `sig-check-limit` (`ReasonCode.SigCheckLimit`). A signature over the
  same RRset under the same keys is checked once, and a check counts once for
  each 64 KiB of the RRset. What a signed RRset has beyond 64 KiB counts in
  every answer it is looked at in, also when no check is left to make. An RSA
  key of more than 4096 bits, the most DNSSEC allows, verifies no signature,
  and an ECDSA signature of a wrong length is not taken apart. Affects v0.9.1
  through v0.21.0.
- **The records of earlier answers could keep a CPU busy for seconds**
  (dnsdata-go UF-032). The verifier asks for a DS record at each label of a
  name. It kept the records of all these answers together, and looked at all
  of them again after each answer. Each answer is now judged by itself, which
  also corrects some verdicts (see Fixed and Changed). Affects v0.4.0 through
  v0.21.0.

### Fixed

- A DNS response with the TC (truncated) flag set, which may lack records,
  was used as if it were complete, except over UDP. A signed domain could be
  Bogus or Indeterminate, and so could an unsigned one, where only the
  answer was cut short; with a cache the truncated answer stayed in it. Such
  a response is now an error: `validate()` rejects with
  `VerifierResolverError`, and nothing is cached (dnsdata-go UF-024). No
  truncated response was found to give a false Secure verdict.
- A DNSKEY that must not sign zone data was accepted: one without the Zone
  Key flag, or with a protocol other than 3 (RFC 4034 §2.1.1 and §2.1.2,
  RFC 4035 §5.3.1). Such a key now verifies no RRSIG:
  `DNSSecZone.check_rrsig` reports `SigStatus.NoMatchingKey`, and data
  signed with it alone is Bogus (`no-matching-key`) (dnsdata-go UF-025).
  Only a key in a DNSKEY RRset that itself verified was affected, so this
  could not be used without the zone's keys.
- The answers of one zone were joined before they were judged (dnsdata-go
  UF-032). With a server that gives an RRset other data or signatures in the
  next answer, as one that signs when it is asked does, the joined RRset had
  no valid signature: a type that does not exist at a name was Indeterminate,
  an alias whose target changes Bogus, and a negative answer had no
  `negativeSoa`. Each answer is now judged by itself.
- A name whose top-level domain does not exist was Indeterminate although the
  root zone, signed with NSEC, denies it. It is SecureNXDomain (dnsdata-go
  UF-028).
- A query of type DS at a signed delegation was Bogus (`no-rrsig`) with
  `cutDiscovery: 'label'`, the default. It is Secure: the DS is data of the
  parent zone (RFC 4035 §2.4) (dnsdata-go UF-029).
- A query of type RRSIG answered with RRSIGs was Bogus. An RRSIG is not
  signed itself (RFC 4035 §2.2), so the verdict is Indeterminate (dnsdata-go
  UF-030).
- A DS with a SHA-1 digest is ignored where the delegation has one with a
  SHA-256 digest and a supported algorithm (RFC 4509 §3) (dnsdata-go UF-031).
  A zone whose keys match the SHA-1 one only is Bogus (`ds-mismatch`).
- In records given as text, some letters outside ASCII were read as ASCII ones:
  in the hashes of an NSEC3 (U+0131 as "I", U+00DF as "SS" and others), in the
  names of SvcParamKeys (U+212A as "k") and in `CLASS<n>` (U+017F as "S")
  (dnsdata-go UF-035). Such a record is now malformed. No forged data could be
  made to verify that way, and records read off the wire do not have these
  letters.
- Documentation: `SigCheck` said that a KSK's RRSIG over the DNSKEY RRset
  counts as verified once the KSK matches its DS. Since v0.9.1 its
  signature has to verify as well.

### Changed

- `DoHClient`, `DoTClient`, and `AuthClient` over TCP, take a response with
  the TC flag set as a failure of that server and try the next one. So
  `query` and `query_raw`, which return the response as received, no longer
  return one with the flag set (over UDP they never did); when every server
  truncates, the error's `cause` is the new `DoHTruncatedError`,
  `DoTTruncatedError` or `AuthTruncatedError`. A truncated UDP reply is
  retried over TCP as before.
- **An answer that lacks some of its proof can get another verdict**
  (dnsdata-go UF-032). A proof is taken from the answer to the query alone;
  what is missing there is no longer made up for by the answers to the DS
  queries before it. DNSSEC has every server send the whole proof (RFC 4035
  §3.1, RFC 5155 §7.2), but behind a server or a forwarder that leaves out
  NSEC or NSEC3 records or their RRSIGs, a negative or a wildcard answer that
  was Secure or Insecure can now be Indeterminate or Bogus. If you see that
  after the upgrade, ask the zone's own servers or another resolver.
- **The text of an RRSIG, DNSKEY, DS, NSEC, NSEC3 or NSEC3PARAM record, and
  the digest of a trust anchor, is read as dnsdata-go and dnsdata-rs read
  it** (dnsdata-go UF-033). This matters for a resolver or a cache of your own
  that gives records as text, and for trust anchors written by hand; the DoH,
  DoT and authoritative resolvers read records off the wire. Hexadecimal with
  another character or an odd number of digits, and base64 with another
  character or the wrong padding, were read as far as they went; such a record
  is now malformed and does not verify. No forged data could be made to verify
  that way: what was read still had to match. Spaces, tabs and line ends
  within a digest, a key or a signature are read, as RFC 4034 §2.2, §3.2 and
  §5.3 allow: in the digest of a trust anchor as before, though no longer
  other white space such as a no-break space, and in records now line ends
  too (dnsdata-go UF-034). An anchor whose digest is empty or not hexadecimal
  is left out, and when no other one matches, `bogusReason` names it. An RRSIG
  whose type covered is written `TYPE1`, or is followed by a tab, is now
  found, and white space around a value is left out. An NSEC that lists no
  types, which no zone should publish, was malformed, off the wire too; it is
  now read, and a denial signed with one is no longer Indeterminate.
- A query that does not follow a CNAME, such as one of type RRSIG, `*` or
  AXFR, for a name that a wildcard CNAME in an Opt-Out span answers is
  Indeterminate with `cutDiscovery: 'label'` too, where it was Insecure.
  `'label'` and `'signer'` now give the same verdicts.

## [0.21.0] — 2026-12-26

A security release, together with dnsdata-go and dnsdata-rs: the verifier
could accept forged DNS responses. **Every earlier version is affected;
please upgrade.** The security advisories of this repository describe who is
affected and how. Some answers get a different verdict (see Changed), hence
a minor release.

### Security

- **Data signed with a key that is not the zone's could be Secure**
  (dnsdata-go UF-021). A DNSKEY whose owner name was spelled differently
  from the zone's was used without having been verified, the DS records of
  the parent were consulted without having been verified, and a second
  DNSKEY answer could add a key to a DNSKEY result. The verifier now treats
  all spellings of a name as the same name, with one RRset, and uses only
  the keys of the DNSKEY RRset that chained to the DS. Affects v0.4.0
  through v0.20.0.
- **Records that prove nothing were accepted as denial and wildcard proofs**
  (dnsdata-go UF-022), so that existing data could be SecureNXDomain or
  SecureNoData, a signed zone Insecure, or a wildcard's data Secure at a name
  it does not apply to. Now: the next closer name is taken only from an RRSIG
  that verifies; an NSEC whose next name is below a name does not prove that
  name absent; an NSEC or NSEC3 expanded from a wildcard is not used; the
  records of a delegation or a DNAME do not deny the names below it, nor
  those of an apex its DS; an Opt-Out span needs the closest encloser proof;
  a type bitmap says nothing about a query for `*` and the other types 128 to
  255; a query of type CNAME, NSEC, RRSIG or `*` is not decided by what is at
  the target of a CNAME, nor one of type CNAME by what is at that of a DNAME;
  and the NSEC of the parent zone is not the Secure answer to a query for the
  NSEC at a delegation. Affects v0.4.0 through v0.20.0.
- **Records given to the verifier as text could say more than was signed**
  (dnsdata-go UF-023). A number too large for its field was cut to the low
  bits of the field when the signature was checked, and used as it was
  written otherwise. This held for every number of a record, the RRSIG dates
  included, so an expired signature could be made to look current, existing
  data could be denied, and (from v0.15.0) a signed zone could be Insecure.
  The target of an alias and the value of an answer could include extra text
  after the signed data. The DoH, DoT and authoritative resolvers of this
  library read records off the wire and are not affected. Affects v0.4.0
  through v0.20.0.
- The TTL reported with a Secure answer could be longer than the signed one,
  with every resolver (dnsdata-go UF-023, RFC 4035 §5.3.3). Affects v0.7.0,
  the first with `Result.answer`, through v0.20.0.
- `DNSSecZone.check_rrsig`, `verify_rrsig`, `check_rrset` and `verify_rrset`
  reject (`SigStatus.Invalid`, no error) an RRSIG when the RRset's name is
  not at or below its signer, when its Labels field is above the name's label
  count (RFC 4035 §5.3.1), or when the wildcard owner it rebuilds is not
  within the signer (draft-zhang-dnssec-wildcard-validation-03 §4.1). Before,
  code that put the DNSKEYs of several zones in one `DNSSecZone` could accept
  data at a name in a parent zone signed by a child zone's key, as described
  in "Mind the Gap" (arXiv 2512.11431). The verifier already rejected data of
  this shape (dnsdata-go UF-020).

### Changed

- An Opt-Out response without the closest encloser proof that RFC 5155
  §7.2.4 has servers send is Indeterminate, or Bogus when it comes with
  unsigned data; it was Insecure.
- A wildcard answer, an NXDOMAIN or a wildcard NODATA whose next closer name
  is in an Opt-Out span is Insecure with the reason code `opt-out`, also when
  the DS answers did not show the span; it could be Secure, SecureNXDomain or
  SecureNoData (RFC 5155 §9.2).
- A query for a type from 128 to 255, such as `*`, is Indeterminate at a name
  that has records; it was SecureNoData, also for a complete answer (RFC 6840
  §4.2), or, at the owner of a CNAME, the outcome at its target (RFC 1034
  §3.6.2).
- A query of type CNAME, NSEC or RRSIG does not follow a CNAME at the name
  asked for (RFC 1034 §3.6.2, RFC 4035 §2.5); the verifier did when the answer
  lacked the record. Without the record or a proof that it does not exist, the
  verdict is Indeterminate.
- A query of type CNAME below a DNAME is Indeterminate, also when the answer
  has the CNAME synthesised from the DNAME, which has no signature. It was
  Bogus, or the outcome at the DNAME's target when the answer lacked the
  CNAME (RFC 6672 §3.1).
- In a zone with NSEC3, a query of type NSEC at the owner of a CNAME is
  SecureNoData when its NSEC3 is in the answer; the CNAME kept that from being
  a proof (RFC 4035 §2.5). The `memory` resolver sends the NSEC3; it sent the
  CNAME.
- A query of type NSEC at a delegation that is answered with the NSEC of the
  parent zone is Indeterminate. It was Bogus, or Secure with
  `cutDiscovery: 'signer'`. A server of both zones may answer so (RFC 4035
  §3), but that record does not list the types at the name.
- In a zone with NSEC, a name whose wildcard is an empty non-terminal is
  SecureNoData; it was SecureNXDomain (RFC 4592 §2.2.2). The `memory`
  resolver answers such a name with NODATA; it answered NXDOMAIN.
- A negative answer whose only NSEC or NSEC3 records are of the kinds no
  longer used (see Security) is Indeterminate. An NSEC3 with an unknown flag
  is ignored (RFC 5155 §8.2).
- An RRSIG, NSEC or NSEC3 that does not parse, and a denial record whose
  signature cannot be checked (an unsupported algorithm, for example), is
  left out, and `validate()` goes on with the other records; it rejected with
  the error. For this, `DNSSecZone.handler` returns `null` for a record that
  does not parse; it threw.
- `Result.answer` holds what was signed: `value` is the presentation form of
  the RDATA, as for a record read off the wire (for a type the library does
  not decode the RFC 3597 form, also when the record was given as text), the
  owner and signer names are written as names read off the wire are, in the
  letter case received, and a record received twice is listed once.
- The `ttl` in an answer, an alias step and `negativeSoa` is not above the
  signed original TTL, nor above the time until the signature expires (RFC
  4035 §5.3.3). It was the TTL received.
- `Zone` finds an RRset under any spelling of its owner name: letter case,
  escapes and the final dot make no difference. Each record keeps the
  spelling it was added with. `equal_canonical_names` reads escapes and folds
  ASCII letters only (RFC 4343).
- A number in the text of a record that is too large for its field, has a
  sign or is followed by other characters is an error when the record is
  parsed or encoded, and so is an RRSIG date before 1970 or after 2106 or one
  that does not exist. In a LOC record the altitude, the seconds, the size
  and the precisions may have a sign and a fraction; a coordinate or an
  altitude that its field cannot hold is an error. A name with a character
  above U+00FF, which stands for no octet, is an error when it is encoded
  (`DNSWireError`); the character was cut to its low 8 bits.
- `ResourceRecord` throws a `DNSZonePresentationFormatError` for a TTL that
  is not an integer from 0 to 2^32-1, or a class or type, given as a number,
  that is not one from 0 to 65535. The signature was checked over the low
  bits of such a class, and `Result.answer` held the class and the TTL as
  given.
- An RRset with records of more than one class does not verify, and
  `sign_zone` throws a `SignerError` for one.
- Only the RRSIGs by the zone the verifier walked to are checked; for the DS
  of a delegation on the way that is the parent zone. An RRSIG by another
  signer is no longer listed in `Result.chain`, and an RRset with no RRSIG by
  its zone has the reason code `no-rrsig` (it was `no-matching-key`); the
  error class, `VerifierSigInvalidError`, is the same.

### Fixed

- An answer that writes owner names with upper-case letters validates; it
  could be Bogus. The records of one RRset may even differ in it.
- A query for a wildcard's own name, such as `*.example.test.`, validates; it
  was Bogus with `wildcard-proof-missing` (RFC 4034 §3.1.3).
- A wildcard just below the root can be signed and its answers validate;
  `sign_zone` and `validate()` failed with an error. `WildcardInfo.source`
  is `*.` for it.
- `DNSSecZone.find_rrsigs` compares its signer filter as a DNS name, not as a
  string.
- `validate()` no longer throws a `TypeError` for an answer with a record,
  given as text, whose owner is the name of a member of every object, such as
  `constructor`. `result.evidence` lists it like any other.
- Documentation: the entry of 0.19.0 below says that `cutDiscovery: 'signer'`
  gives the same verdict as the default. Two kinds of query differ. One of
  type DS at a signed delegation is Secure with `'signer'` and Bogus with
  `'label'`; one of type RRSIG or `*` that a wildcard CNAME in an Opt-Out span
  answers is Insecure with `'label'`, and Bogus or Indeterminate with
  `'signer'`.

## [0.20.0] — 2026-12-08

Released together with dnsdata-go and dnsdata-rs 0.20.0. `dnsview`
chooses its transport (dnsdata-go UP-023), as dnsdata-rs's already did.
The library is unchanged, hence a minor release.

### Added

- `dnsview -transport udp|dot|doh` chooses how the queries reach the
  server (dnsdata-go UP-023). `udp`, the default, is plain DNS as
  before (UDP, TCP on truncation; `-server` is `ip` or `ip:port`, port
  53). `dot` is DNS over TLS (`-server` is `host` or `host:port`, port
  853; a bare IPv6 address is bracketed; the certificate must match the
  host). `doh` is DNS over HTTPS (`-server` is an `https://` URL, used as
  the only provider). The line's `"server"` is the server as normalised
  for its transport; `-cd` applies to every transport; DoT and DoH trust
  the system roots. An unknown transport, or `doh` without an `https://`
  URL, is a usage error (exit 2). Without `-transport` the arguments,
  lines and exit codes are unchanged. Same in dnsdata-go and dnsdata-rs.

## [0.19.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-rs 0.19.0. The verifier
can find the zone cuts from the RRSIG signer names and ask for the DS at
the cuts only (dnsdata-go UP-026). It is opt-in; the default walk and
every existing field are unchanged, hence a minor release.

### Added

- Opt-in zone-cut discovery from RRSIG signer names (dnsdata-go
  UP-026): `new Verifier({ ..., cutDiscovery: 'signer' })`. The verifier
  asks for the answer first, takes the zone that signed it from the
  RRSIG signer name, and climbs through the signers of the DS RRsets to
  the root, so it asks for the DS at the zone cuts only, not at every
  label. The chain is then verified from the root down as before; the
  verdict and `result.chain` are the same, and `result.evidence` lacks
  the denial records of the DS queries at names that are not cuts. When
  the answer or a DS on the way gives no usable signer (an unsigned
  answer, among others) the label walk is used and a `cut-fallback` step
  (`StepKind.CutFallback`, detail a `CutFallback` value) is emitted. A
  negative answer takes its signer from the RRSIG over the SOA only. The
  default, `'label'`, is unchanged; any other value throws
  `VerifierConfigError`. Same in dnsdata-go and dnsdata-rs.
- `dnsview -cut-discovery label|signer` (default `label`).

## [0.18.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-rs 0.18.0. The reason
code of an insecure delegation says how it was found (dnsdata-go
UF-019). Two cases that were `no-ds` now have codes of their own, a
change a caller can see in `reasonCode`, hence a minor release; the
error class is the same.

### Changed

- `Result.reasonCode` tells the three kinds of insecure delegation apart
  (dnsdata-go UF-019). `no-ds` now means only a DS proven absent by an
  NSEC, or by an NSEC3 matching the child's name. An NSEC3 with the
  Opt-Out flag covering the child's name (RFC 5155 §6, §9.2) gives the
  new code `opt-out` (`ReasonCode.OptOut`): it proves no signed
  delegation there, not that the DS is absent. A DS RRset holding no DS
  of an implemented algorithm and digest type (RFC 4035 §5.2, RFC 6840
  §5.2; dnsdata-go UF-017) gives the new code `ds-unsupported`
  (`ReasonCode.DSUnsupported`). Both were `no-ds` before. The verdict,
  `insecureAt`, `insecureReason` and the error are unchanged:
  `result_error()` returns a `VerifierNoDSError` for all three. Same in
  dnsdata-go and dnsdata-rs.
- Shared vectors (`tests/testdata/signed/cases.json`, copied from
  dnsdata-go) pin `reasonCode: "no-ds"` on `www.insecure.test.`.

### Added

- `no_ds_proof(parent, childName)` returns the insecure delegation's
  reason code with its reason (`NoDSProof`); `prove_no_ds*` keep their
  types.

## [0.17.0] — 2026-12-07

Released together with dnsdata-go and dnsdata-rs 0.17.0. A secure
negative answer carries the SOA it came with and its negative-caching
TTL, and each alias hop its record's TTL (dnsdata-go UP-025). New
fields only; no existing field changes its name or meaning, hence a
minor release.

### Added

- `Result.negativeSoa?: NegativeSOA`: on a `secure-nodata` or
  `secure-nxdomain` verdict, the SOA the negative answer carried, from
  the zone that gave it (the terminal zone after alias hops), when one
  of its RRSIGs verifies: `zone`, the SOA's `ttl` as received, its
  `minimum` field, and `negativeTtl`, the smaller of the two, how long
  the negative answer may be cached (RFC 2308 §5). Without a verifiable
  SOA it is absent and the verdict is unchanged, as the SOA is not part
  of the denial proof (dnsdata-go UP-025). Same in dnsdata-go and
  dnsdata-rs.
- `AliasStep.ttl: number`: the TTL of the signed CNAME or DNAME record
  of the hop as received; for a DNAME hop, the DNAME's (dnsdata-go
  UP-025). Same in dnsdata-go and dnsdata-rs.
- Shared vectors (`tests/testdata/signed/cases.json`, copied from
  dnsdata-go): the optional case keys `negativeSoa` and `aliasTtls` on
  the negative and alias cases, and a case for the empty non-terminal
  `wild.example.test.` (NODATA).

### Changed

- The in-memory authority (`memory`) puts the apex SOA and its RRSIGs in
  every NODATA and NXDOMAIN answer, as the authority section of a signed
  negative answer carries them (RFC 4035 §3.1.3); they were missing.

## [0.16.0] — 2026-12-04

Released together with dnsdata-go and dnsdata-rs 0.16.0. A CNAME or
DNAME hop synthesised from a wildcard carries its `WildcardInfo`, and
it needs the proof that the next closer name does not exist; without
it the hop is Bogus where it was Secure (dnsdata-go UP-024). Both
change what callers see, hence a minor release.

### Added

- `AliasStep.wildcard?: WildcardInfo`: a CNAME or DNAME hop whose
  record was synthesised from a wildcard carries the same `WildcardInfo`
  as `Result.wildcard`, which still describes only the terminal answer
  (dnsdata-go UP-024). Same in dnsdata-go and dnsdata-rs.
- Shared vectors (`tests/testdata/signed/`, copied from dnsdata-go): the
  wildcard CNAMEs `*.wc` and `*.wcw`, two cases for them, and the
  optional case keys `wildcard` and `aliasWildcards`.

### Fixed

- A CNAME or DNAME synthesised from a wildcard now needs the proof that
  the next closer name does not exist, as a wildcard answer always has
  (RFC 4035 §5.3.4); without it the hop is Bogus with
  `wildcard-proof-missing` and is not followed. It was followed as
  Secure.

## [0.15.0] — 2026-12-03

Released together with dnsdata-go 0.15.0 and the first release of
dnsdata-rs; the three keep the same version numbers from now on. The
`evidence` keys of RRSIGs change (UF-012), and a DS RRset with no usable
DS turns a Bogus result into Insecure (UF-017), hence a minor release.
Names that hold white space, `.`, `\`, control octets or octets above
0x7f are now presented with escapes (UF-014).

### Changed

- The key of an RRSIG in `Result.evidence.rrsigs` names the type the
  RRSIG covers, not the type of the query whose answer carried it
  (UF-012, as dnsdata-go): the RRSIG of an NSEC that denies DS at
  `www.example.test.` is now under `www.example.test./NSEC`, not
  `www.example.test./DS`, and a CNAME's RRSIG under `<owner>/CNAME`, not
  `<owner>/A`. Keys that named the query type change, and signatures
  over one RRset that came in answers to different queries merge under
  one key. Verdicts do not change. mailsec-probe does not read the
  evidence lists.
- A DNSKEY / CDNSKEY value without key data and a DS / CDS value
  without digest are rejected with `DNSZonePresentationFormatError`
  (UF-013, as dnsdata-go): before, `257 3 13 ` encoded to the four
  fixed octets. An empty key or digest has no use.
- `default_providers()`, and with it a `DoHClient` without
  `providers`, tries Cloudflare, then Google, then Quad9, the order of
  dnsdata-go (UF-018); it was Google first.
- Domain names are presented and read with the RFC 1035 §5.1 escapes
  (UF-014, as dnsdata-go): a label octet `.` or `\` is written `\.` or
  `\\`, and an octet outside 0x21–0x7e (white space, control octets,
  0x80–0xff, which were U+0080–U+00FF characters before) as `\DDD`; the
  name encoders, the strict zone reader and the label helpers read `\X`
  and `\DDD`, count label lengths in octets, and only a dot that is not
  escaped ends a label. So every name survives decode → encode, and
  canonical order compares the octets. Presentation strings and
  `Result` JSON values change for names that hold such octets only (no
  shared vector does); a `\` in a name passed in now starts an escape.
  New `split_labels`, `unescape_label`, `is_fully_qualified`,
  `escape_label` and `DNSWireBadEscapeError`.

### Fixed

- A name whose last label ends in an escaped dot (`a\.`) is relative
  everywhere a name is checked for being absolute (UF-014, as
  dnsdata-go): the query builder, the strict reader's `$ORIGIN`,
  `Zone.read_string`'s owner names, `generate_key` / `new_key` owners,
  the `sign_zone` apex, the `new_authority` apex, and
  `equal_canonical_names`. They took the escaped dot for the root label.
  New `trim_final_dot`.
- A delegation whose authenticated DS RRset holds no DS with an
  algorithm and a digest type the library implements is Insecure,
  reason code `no-ds` (UF-017, as dnsdata-go; RFC 4035 §5.2, RFC 6840
  §5.2). It was Bogus (`ds-mismatch`), or `validate()` rejected: with
  a plain `Error` for a DS of an unknown digest type whose key tag and
  algorithm named a key (even when a usable DS followed it), and with
  `VerifierError` for a DS of an algorithm the library cannot verify.
  One usable DS keeps the usual checks, so a usable DS that matches no
  key is still Bogus.
- The RRSig signing constructor, and with it `DNSSecZone.sign_rr`,
  sets Labels as RFC 4034 §3.1.3 does (UF-016, as dnsdata-go): 0 for
  the root and without the `*` of a wildcard owner. It counted the
  dots, so an RRSIG made at `*.example.` did not verify the answers
  synthesised from it. `rrsig_labels` of the signer was already right.
- `Result.evidence` lists each DNSKEY, DS and RRSIG value once
  (UF-011, as dnsdata-go). Before, a value was listed again for every
  CNAME / DNAME hop (each hop walks from the root), and when two answers
  carried the same record, such as one NSEC3 denying DS at two names.
  Verdicts do not change; the `evidence` object of a Result that
  followed an alias is shorter.

## [0.14.0] — 2026-12-03

The auth client retransmits over UDP, as dnsdata-go 0.13.0 (UP-022).
Until now it sent one datagram per server and waited 5s; with a single
server configured, one lost datagram failed the query. `timeout_ms` is
now the wait for one attempt (default 2000) and `udp_attempts` the
number of attempts per server (default 3); the query's `signal` bounds
the whole query. Released together with dnsdata-go 0.14.0; the line
skips 0.12 and 0.13 to match it. The shared vectors now include CNAME
and DNAME records whose target is empty or the root, which both
siblings report as Bogus with `alias-target-invalid` (UF-010; the
TypeScript verifier already did).

### Added

- `AuthClientOptions.udp_attempts` and `AUTH_DEFAULT_UDP_ATTEMPTS` (3):
  a query is sent over UDP up to that many times to one server before
  the client moves to the next. Retransmissions reuse the socket and the
  transaction ID, so a late reply to an earlier transmission is
  accepted. Values below 1 mean 1. UP-022.
- `AuthUDPNoReplyError` (a subclass of `AuthTimeoutError`): no reply
  carrying the query's ID came from a server after every attempt.
  `stray` lists the last rejected datagram of each kind seen
  (`AuthIDMismatchError`, then `AuthResponseTooShortError`).
- `AuthAbortedError.cause` is the signal's reason (a `TimeoutError` from
  `AbortSignal.timeout`, for example).

### Changed

- `AuthClientOptions.timeout_ms` is the wait for one transport attempt
  (one UDP transmission and its reply, or one TCP exchange), and
  `AUTH_DEFAULT_TIMEOUT_MS` is 2000 (was 5000, the single UDP wait per
  server). Without a signal one unresponsive server now takes up to
  attempts × timeout (6s by default) before failover. A caller that
  passed its whole budget as `timeout_ms` should pass it as the signal
  (`AbortSignal.timeout`) instead, or the first attempt uses all of it.
- The auth client skips UDP datagrams that are shorter than a DNS
  header or carry another transaction ID and keeps reading until the
  attempt's deadline, instead of failing the server on the first one.
  When only such datagrams arrive, `AuthAllServersFailedError.cause` is
  an `AuthUDPNoReplyError` naming them (it was the `AuthIDMismatchError`
  / `AuthResponseTooShortError` itself).
- The UDP socket is connected to the server, so the kernel drops
  datagrams from other sources and an ICMP port unreachable fails the
  server at once instead of after the timeout.
- Once the signal has fired, no further server is tried; the error is
  `AuthAbortedError` carrying the signal's reason, also when the abort
  ends a dial or the TCP retry.
- `UdpConnection.recv` takes an optional per-call timeout, and a
  `UdpConnection` must keep its socket open after a `recv` timeout and
  keep datagrams that arrive between `recv` calls. Custom `Dialer`s
  written for the one-shot contract need the same change.
- `dnsview` no longer passes `-timeout` to the auth client as the
  per-attempt wait; `-timeout` bounds each validation as before, and
  each query gets the client's default retransmissions.

## [0.11.1] — 2026-12-03

A fix only; the 0.12.0 and 0.13.0 features of dnsdata-go (OPKEY
RDATA, UDP retransmission) are not ported yet, so the line stays 0.11.

### Fixed

- `rdata_to_string` checks RDATA bounds. A name in RDATA that runs past
  the end of the RDATA (NS, CNAME, PTR, DNAME, MX, SRV, SOA, NSEC;
  RRSIG already checked its signer) now throws `DNSRDataDecodeError`;
  before, those types returned a name made of the following record's
  octets, and an NSEC of that kind listed no types. RDATA that does not
  lie within the message also throws `DNSRDataDecodeError` instead of a
  `RangeError` from `DataView` (RRSIG, SOA) or a silently short bitmap
  (NSEC). Shared vectors `tests/testdata/rdata_bounds.json`, the same
  fix as dnsdata-go 0.13.1 (UF-009).

## [0.11.0] — 2026-10-10

Names in the RDATA of NSEC, SVCB and HTTPS keep their case on the wire,
as RFC 4034 §6.2 with RFC 6840 §5.1 requires, so signatures made by
other signers (BIND keeps the case) over mixed-case NSEC next names and
SVCB / HTTPS targets verify. The NSEC case affected denial-of-existence
proofs from any zone with a mixed-case owner name. Adds
`domain_name2wire_preserve_case`. **Re-sign** zones signed by
`dnssec/signer` up to 0.10.1 that have upper-case letters in owner
names, NSEC next names or SVCB / HTTPS targets. Ports dnsdata-go
v0.11.0; coordinated release with it.

### Fixed

- Names in the RDATA of NSEC, SVCB and HTTPS keep their case on the
  wire. They were lowercased like the names of the types on the
  RFC 4034 §6.2 list, but RFC 6840 §5.1 takes NSEC off that list and
  SVCB / HTTPS were never on it, so their canonical form keeps the case.
  Signatures made by other signers (BIND `dnssec-signzone` keeps the
  case) over an NSEC with a mixed-case next name, or over an SVCB /
  HTTPS with a mixed-case target, failed to verify — through the
  resolvers for NSEC, and for zone text for all three. NS, CNAME, MX,
  SRV, NAPTR, RP, SOA, RRSIG and the other list types are still
  lowercased. A test vector signed by BIND is in `tests/testdata/bind/`
  (dnsdata-go UF-008). **Re-sign** a zone signed by `dnssec/signer` up
  to 0.10.1 if it has an owner name, an NSEC next name or an SVCB /
  HTTPS target with upper-case letters: those signatures were made over
  the lowercased names and no longer verify (they did not verify with
  other validators either).

### Added

- `domain_name2wire_preserve_case`: `domain_name2wire` without the
  lowercasing.

### Changed

- `rdata_to_string` prints an SVCB / HTTPS whose target has upper-case
  letters in presentation form instead of the RFC 3597 generic form,
  since the zone parser now reads it back octet for octet.

## [0.10.1] — 2026-10-06

Completes the 0.10.0 migration note for code that relied on the zone
handlers (TLSA, SMIMEA, SVCB, HTTPS, ...) registered globally, and adds
a one-line way to give a `Verifier` its own copy of them. The default
`Verifier` is unchanged. Ports dnsdata-go v0.10.1; coordinated release
with it.

### Added

- `VerifierOptions.zoneHandlers`: when `true`, the Verifier's own
  registry holds the bundled zone handlers
  (`register_legacy_handlers_into`) next to the DNSSEC ones. Use it when
  the resolver returns records in presentation form without their RDATA
  octets (e.g. an in-memory authority built from zone text); the default
  registry stays untouched. Combining it with `registry` throws
  `VerifierConfigError`. Ports dnsdata-go `verifier.WithZoneHandlers`.

### Changed

- The `no encoder for <name> <type>` error of a zone with its own
  registry (every Verifier's) also names `VerifierOptions.zoneHandlers`.

## [0.10.0] — 2026-10-06

Verifier results say why a validation failed and which signatures were
checked, and verification can be streamed: `Result.reasonCode` and
`result_error()` (MUST 12), `ZoneStep.signatures` (MUST 3),
`VerifierOptions.onStep` (SHOULD 14). Each `Verifier` owns its RR handler
`Registry` (MUST NOT 22) and no longer needs `registerAllHandlers()`.
**Breaking:** a `Verifier` no longer sees the zone handlers registered
with `registerAllHandlers()` / `register_legacy_handlers()`; a resolver
that returns TLSA, SVCB, ... in presentation form without their RDATA
octets now fails with `no encoder for <name> <type>` (see Changed).
Includes the 0.9.1 security fixes. Ports dnsdata-go v0.10.0; coordinated
release with it.

### Changed

- `Verifier` resolves record handlers through a registry it owns: by
  default a fresh one holding the DNSSEC handlers only, or
  `VerifierOptions.registry`. It no longer needs `registerAllHandlers()`
  (or `register_dnssec_handlers()`) and never touches the default
  registry (DESIGN.md §4 MUST NOT 22). Verdicts are unchanged. Ports
  dnsdata-go `d359fce`.
- **Breaking:** a `Verifier` no longer sees handlers registered
  globally. Answers the bundled resolver clients receive carry their
  RDATA octets and validate as before; records whose presentation form
  needs a zone handler (TLSA, SMIMEA, SVCB, HTTPS, ... without their
  received RDATA, e.g. from an in-memory authority built from zone text)
  fail with `no encoder for <name> SVCB (...)`. Give the Verifier a
  registry with both handler sets:

  ```ts
  const registry = new Registry();
  register_dnssec_handlers_into(registry);
  register_legacy_handlers_into(registry);
  const v = new Verifier({ resolver, registry });
  ```

  or, from 0.10.1, `new Verifier({ resolver, zoneHandlers: true })`.
  Passing `default_registry()` restores the old sharing (this note was
  completed in 0.10.1).
- The handler cached on a `ResourceRecord` is tied to the registry that
  built it and is never returned for another registry, so Verifiers
  with different registries can share one cache.
- A Bogus result's `chain` now ends with a step for the zone where
  validation failed (root DNSKEY, DS or DNSKEY of the descent), with
  its DNSKEYs / DS digests as far as they were loaded, the failing
  `signatures`, and no `signedBy`. Before, the chain stopped at the
  last zone that validated. `signedBy` names the trusted KSK whose
  RRSIG verified the DNSKEY rrset, rather than the first trusted one.

### Added

- `Registry` (`zone/registry.ts`): a map from RR type to handler
  factory, with `register(type, factory, rdata_factory?)` (a `null`
  factory removes the entry), `lookup(type)` and `lookup_rdata(type)`.
  The module registry is `default_registry()`; `register_rr_handler`,
  `register_dnssec_handlers`, `register_legacy_handlers`,
  `registerAllHandlers` and the signer use it as before. Ports
  dnsdata-go `4003958`.
- `ResourceRecord.get_handler(registry?)`, `get_wire_body(builder,
  registry?)` and `has_encoder(type, registry?)` take an optional
  registry (default: the default one).
- `register_dnssec_handlers_into(registry)` and
  `register_legacy_handlers_into(registry)`: the bundled handler sets,
  installed into a caller-owned registry.
- `DNSSecZone.set_registry(registry | null)`, `get_registry()` and
  `handler(rr)`: a zone resolves its DNSKEY / RRSIG / DS / NSEC / NSEC3
  handlers, and the RDATA of its digest targets, through its registry.
- `VerifierOptions.registry` and `Verifier.registry`.
- `SigStatus` (`Verified`, `Expired`, `NotYetValid`,
  `UnsupportedAlgorithm`, `NoMatchingKey`, `Invalid`, with the values
  `verified`, `expired`, `not-yet-valid`, `unsupported-algorithm`,
  `no-matching-key`, `invalid`), `DNSSecZone.check_rrsig` (one RRSIG:
  why it failed, as `SigResult { rrsig, status, error? }`),
  `DNSSecZone.check_rrset` (every RRSIG over an rrset) and
  `rrset_verified` (folds those into `verify_rrset`'s answer). Ports
  dnsdata-go `5d507e9`. `verify_rrsig` / `verify_rrset` are now
  `check_rrsig` / `check_rrset` reduced to a bool; their verdicts are
  unchanged. They throw an error met while checking (a malformed key,
  an rrset that does not encode) only when no RRSIG verified, rather
  than as soon as it is met.
- `DNSSecUnsupportedAlgorithmError`: a key's algorithm is not
  implemented (`SigStatus.UnsupportedAlgorithm`). Ed448 is still
  verified, unlike in dnsdata-go.
- `Result.reasonCode` (JSON `reasonCode`, absent when there is none):
  the machine-readable cause of a failing verdict, set on every Bogus
  and Insecure result, as a `ReasonCode` value. Codes and the class
  `result_error(result)` returns: `no-ds` → `VerifierNoDSError`
  (Insecure), `no-dnskey` → `VerifierNoDNSKEYError`,
  `trust-anchor-mismatch` → `VerifierTrustAnchorMismatchError`,
  `ds-mismatch` → `VerifierDSMismatchError`, `no-rrsig` /
  `no-matching-key` / `sig-invalid` → `VerifierSigInvalidError`,
  `sig-expired` / `sig-not-yet-valid` → `VerifierSigExpiredError`,
  `unsupported-algorithm` → `VerifierUnsupportedAlgoError`, and
  `alias-loop`, `alias-limit`, `alias-target-invalid`,
  `wildcard-proof-missing` → `VerifierBogusError`. RRSIG failures are
  named from the per-RRSIG statuses, by the precedence expired,
  not-yet-valid, invalid, no-matching-key, unsupported-algorithm (the
  last only when every RRSIG has it). Ports dnsdata-go `67829e1`.
- `result_error(result)`: undefined without a code, otherwise an
  instance of the code's class whose message carries the code, the
  failure point and the human reason. The classes of the Bogus-only
  codes extend the new `VerifierBogusError` (dnsdata-go `ErrBogus`), so
  every error for a Bogus result is a `VerifierBogusError`.
- New error classes `VerifierBogusError`, `VerifierNoDSError`,
  `VerifierNoDNSKEYError`, `VerifierDSMismatchError`,
  `VerifierSigExpiredError`, `VerifierSigInvalidError`,
  `VerifierUnsupportedAlgoError`; `VerifierTrustAnchorMismatchError` now
  extends `VerifierBogusError`. `validate()` never throws the
  classified ones, except: when every signature over an rrset uses an
  unsupported algorithm it rejects with `VerifierUnsupportedAlgoError`,
  whose `result` is the Indeterminate Result carrying
  `unsupported-algorithm` (dnsdata-go returns that Result with its
  error). Other errors met while checking the signatures of a DS,
  DNSKEY, answer, CNAME or DNAME rrset (an rrset without an encoder, a
  malformed key) now reject as `VerifierError`, with the cause's
  message, instead of as the raw error.
- `ZoneStep.signatures` (absent when empty): one `SigCheck` per RRSIG
  examined at the zone, in check order: the DS rrset of the descent
  into the zone, the DNSKEY rrset, then the answer / CNAME / DNAME
  rrsets verified there (denial NSEC / NSEC3 records are not listed).
  Every RRSIG over those rrsets is checked and listed, not only the
  first that verifies; verdicts are unchanged. `SigCheck` is `{ name,
  rrType, keyTag, algorithm, signer, inception, expiration, result }`,
  the times as RFC 3339 UTC strings and `result` a `SigStatus` value.
  A step an earlier alias hop added only gains the checks it lacks.
  Ports dnsdata-go `6cef240`.
- `VerifierOptions.onStep?: (e: StepEvent) => void`: streams the steps
  of every `validate()` call (DESIGN.md §4 SHOULD 14). `StepEvent` is
  `{ kind, zone, sig?, detail }`; `kind` is a `StepKind`: `query`,
  `cache-hit`, `ds`, `dnskey`, `zone`, `sig`, `alias`, `insecure`,
  `bogus`, `answer`. Sig events are emitted as SigChecks enter
  `Result.chain` (one to one, `sig` a copy), zone events root first,
  `answer` last. The handler runs synchronously inside `validate()` and
  never after its promise settles; absent, it costs nothing. The
  library still never writes to stdout or stderr. Ports dnsdata-go
  `19c5fee`.

### Fixed

- `ZoneStep.dsDigests` was always absent: it was read from the child
  zone, while the DS records live in the parent's response. It now
  lists the DS records that authorised the descent into the zone (none
  for the root). Ports dnsdata-go `0f9f5cb`.

## [0.9.1] — 2026-10-06

Security patch on v0.9.0: the chain verifier authenticated DNSKEYs
too loosely. Affects every tagged release, v0.4.0 through v0.9.0.
Contains only these fixes; no other change since v0.9.0.

### Security

- **DNSKEY rrset signatures in KSK mode were not checked.** An
  SEP-flagged key was accepted over a DNSKEY rrset without verifying
  the signature octets, so a key added to a zone's DNSKEY rrset (the
  root's included) could make forged data validate Secure; it is now
  Bogus.
- **Unauthenticated keys were accepted.** Any key in a zone the
  verifier entered was trusted, and a key without the SEP flag was
  checked only against its own signature. A KSK is now trusted only
  when that exact DNSKEY (owner and RDATA) matches a configured trust
  anchor or a DS record of the validated parent DS rrset, and the SEP
  flag plays no part: a zone whose DS-matched KSK lacks the SEP flag
  now validates Secure instead of Bogus.
- **DNSKEYs were taken from other answers.** A DNSKEY carried in the
  leaf answer or a DS answer, or one at an unrelated owner named as
  the leaf RRSIG's signer, joined the zone and could sign data that
  validated Secure. A DNSKEY is now taken only from the answer to the
  DNSKEY query for its own owner; others are dropped from the zone and
  from `Result.evidence.dnskeys`, and such data is now Bogus.
- `DNSSecZone.verify_rrsig` with an unknown `KeyVerifyMode` value
  accepted any key; it now fails closed.

### Changed

- `DNSSecZone.verify_rrsig` tries every DNSKEY at the signer with the
  RRSIG's key tag and algorithm, and verifies the signature in every
  mode. `ZSK` accepts a key whose DNSKEY rrset verifies in KSK mode;
  `CSK` either.
- `DNSSecZone.verify_delegation_signer` accepts only a key added with
  `add_trusted_key` or one matching a DS record in the parent zone;
  `add_sep` / `is_secure_entry_point` remain as informational marks.

### Added

- `DNSSecZone.add_trusted_key(key)` / `is_trusted_key(key)` and
  `DNSSecZone.find_dnskeys(signer, keytag?, algorithm?)`.

## [0.9.0] — 2026-10-05

Coordinated release with dnsdata-go v0.9.0 (port-back of UP-020). A
diagnostic command, `dnsview`, installed as the package's first `bin`.
The library API and its behaviour are unchanged.

### Added

- `dnsview` (`src/cli/dnsview.ts`, the package's `bin`): a diagnostic
  command that validates queries against one server (UDP, TCP on
  truncation) and prints, per query, one JSON line
  `{"query","server","error"?,"result"}` with the verifier `Result`.
  `-server` is required; `-type` (comma-separated, any case),
  `-anchors` (default: the built-in IANA root anchors), `-cd`,
  `-timeout` (default 10s). NAME may be given in any case, with or
  without the trailing dot: the verifier normalises it, and
  `query.name` echoes it as given. Ports dnsdata-go's `cmd/dnsview`
  (UP-020); both give the same verdicts on `tests/testdata/signed`.

## [0.8.0] — 2026-10-03

Coordinated release with dnsdata-go v0.8.0 (port-back of UP-016 –
UP-019 and UF-007). Transports and signing: a DNS-over-TLS client, the
CD bit on queries, NSEC3 signing with NSEC3 proofs from the memory
authority, and the message parser and RDATA decoder exported from the
entry point. No API is removed, but presentation and verdicts change:
TLSA / SMIMEA / SVCB / HTTPS RDATA is presented by type instead of
`\#`, TXT and CAA use `\DDD` escapes and present UTF-8 as text, and
alias and negative-proof fixes change the verdict of DNAME answers,
alias answers from recursive resolvers and wildcard NODATA. Answers the
clients received now sign as the octets they arrived as, so TLSA / SVCB
validation needs only the DNSSEC handlers registered.

### Added

- `new_resource_record_with_rdata` (and an optional `rdata` argument
  on the `ResourceRecord` constructor): a record with its presentation
  value and the RDATA octets it was received as. `get_wire_body` writes
  those octets when no handler or built-in encoder exists for the type.
  The DoH / auth / DoT clients build their records with it. Ports
  dnsdata-go's `zone.NewResourceRecordWithRData`.
- The package entry point exports the DNS message parser and the
  RDATA presentation decoder: `parse_message`, `Header`, the
  `Question` / `RawRR` / `RawMessage` types, and `rdata_to_string`.
- `FLAG_CD`, `QueryOptions` and `build_query_with_options`: a query with
  the CD (checking disabled) bit, RFC 4035 §3.2.2. `checking_disabled`
  on `DoHClientOptions` and `AuthClientOptions` sets it on every query,
  so a validating upstream returns data it would reject as bogus
  instead of SERVFAIL. Off by default; queries are unchanged. Ports
  dnsdata-go's `WithCheckingDisabled`.
- `nsec3` in `signer.SignOptions` and `signer.build_nsec3`: sign with
  an NSEC3 chain (RFC 5155 §7.1) and an NSEC3PARAM at the apex instead
  of NSEC. `{}` is the RFC 9276 profile (no extra iterations, no
  salt); `iterations`, `salt` and `optOut` (unsigned delegations left
  out of the chain, RFC 5155 §6) are options. NSEC stays the default.
  BIND's `dnssec-verify` accepts both profiles. Ports dnsdata-go.
- The memory authority answers zones signed with NSEC3 with NSEC3
  proofs (RFC 5155 §7.2): NODATA, empty non-terminal, NXDOMAIN,
  wildcard answer and wildcard NODATA, and the referral to a
  delegation without DS, by the matching NSEC3 or, under opt-out, the
  closest provable encloser proof. Ports dnsdata-go.
- `base32hex_encode` is exported from `wire/rdata_decoder`.
- `DoTClient`: a DNS-over-TLS client (RFC 7858) with the shape of the
  auth and DoH clients — `servers` (port 853 by default), `tls` (`ca`,
  `servername`), `timeout_ms`, `checking_disabled`; `query`,
  `query_raw`, and `resolve` returning a `ResolverResponse`. The server
  is authenticated as in RFC 8310 strict privacy (trusted root,
  matching name or address, TLS 1.2 or later). One connection per
  query. Errors are `DoTResolverError` subclasses; `normalize_dot_addr`
  adds the port. Ports dnsdata-go `resolver/dot`.

### Changed

- TXT character-strings and the CAA value use RFC 1035 §5.1 escapes in
  both directions, as in dnsdata-go. `rdata_to_string` writes octets
  that are neither printable ASCII nor part of valid UTF-8 as `\DDD`
  (control characters included); previously they became one code point
  each. Reading a TXT or CAA value, `\DDD` is one octet and `\X` is `X`,
  in quoted strings and bare tokens; previously `\065` read as `065`. A
  `\DDD` above 255 throws `DNSZoneRDataFormatError`. Only space, tab,
  CR and LF separate bare tokens, as in dnsdata-go.
- The CAA value is presented and read like a TXT string, so non-ASCII
  values round-trip (they were presented one code point per octet and
  written back as UTF-8). Shared vectors "TXT control and invalid
  UTF-8" and "CAA non-ASCII and escapes".
- `rdata_to_string` writes TLSA and SMIMEA as `usage selector
  matching-type hex`, and SVCB and HTTPS as `priority target
  key=value ...` (the RFC 9460 mnemonics and `keyNNNNN`, the latter
  with a hex value) instead of the generic `\# <len> <hex>`, as
  dnsdata-go does. Both read back through `ResourceRecord` to the same
  octets; RDATA that would not (keys out of order, an ALPN id with `,`
  or non-ASCII, an IPv4-mapped `ipv6hint`, an uppercase target, empty
  TLSA data) is still generic, as is malformed RDATA. Shared vectors
  "SVCB all keys", "SVCB keys out of order" and "TLSA empty data".
- `AuthClient` writes the TCP length prefix and the query in one write
  (RFC 7766 §8). Its TCP reader, the length framing, the address
  helpers and the conversion of a response into a `ResolverResponse`
  are shared with the DoT client (and the conversion with `DoHClient`);
  results and error messages are unchanged.

### Fixed

- DNAME answers validate. The leaf step tried CNAME before DNAME, and
  the CNAME synthesised from a DNAME has no RRSIG (RFC 6672 §5.3.1), so
  every name below a DNAME was Bogus (dnsdata-go UF-007).
- Alias answers from recursive resolvers validate. The leaf step
  counted records of the asked type regardless of owner, so the alias
  target's RRset in the same answer made the walker verify a qname
  RRset that was not there (UF-007).
- Wildcard NODATA and empty non-terminal NODATA are `secure-nodata`,
  no longer `secure-nxdomain`; an NSEC matching the wildcard is no
  longer taken as its denial. NSEC3 wildcard NODATA (RFC 5155 §8.7) is
  `secure-nodata` instead of `indeterminate` (UF-007).
- `AliasStep.from` of a DNAME hop is the DNAME owner, as documented,
  instead of the name queried in that hop. CNAME hops are unchanged
  (the owner is the queried name). The queried name of a hop is the
  previous hop's `target`.
- `resolver/memory` answers aliases as real authoritative servers do:
  a wildcard CNAME is synthesised for queries of any type (RFC 4592
  §3.3.3), not only CNAME; and a DNAME answer carries the unsigned
  CNAME synthesised from it (RFC 6672 §5.3.1).
- `clone()` of a handler built from RFC 3597 generic RDATA (`\# <len>
  <hex>`) no longer throws. It re-parsed the record's generic value as
  presentation form; it now re-parses the presentation decoded from the
  octets, exposed as `ResourceRecord.handler_value()`.
- A root-anchors file written by dnsdata-go (`"dnskeys": null`, how Go
  encodes an empty list) reads as `dnskeys: []`, matching the
  `RootAnchors` type. New `parseRootAnchors(text)` validates the shape
  and throws `RootAnchorsFormatError`; `loadRootAnchors` uses it and
  still falls back to the built-in anchors on error.
- `rdata_to_string` presents a TXT character-string that is valid UTF-8
  as that text, as dnsdata-go does, instead of one code point per
  octet; the presentation now reads back to the same octets. Other
  octets are presented as before. New shared vector
  "TXT UTF-8 with BOM".
- TLSA, SMIMEA, SVCB and HTTPS answers from the DoH / auth / DoT
  clients validate with only the DNSSEC handlers registered. Since that
  RDATA is presented by type, only the zone handlers could encode it
  back for the RRSIG check, and validation threw "no encoder". The
  clients now keep the received octets on the record
  (`new_resource_record_with_rdata`), and `get_wire_body` writes them
  when no handler or built-in encoder exists for the type. The
  `Verifier` constructor registers nothing. A record that still has no
  encoder fails with an error naming the registration it needs. Shared
  vector `tests/testdata/handlers`, served over UDP.
- A name below a DNAME in a zone signed with opt-out NSEC3 follows the
  DNAME. The walker asked for DS at every ancestor of the query name
  and took an opt-out NSEC3 that happened to cover the name's hash
  (sent as the denial for the DNAME owner) as proof of an unsigned
  delegation, so the verdict was Insecure at the query name with no
  DNAME hop. A name below a DNAME is never a zone cut (RFC 6672 §2.4;
  RFC 6840 §4.1), so no "no DS" proof is sought for it.

## [0.7.0] — 2026-09-24

Coordinated release with dnsdata-go v0.7.0 (port-back of UP-010..015
and UF-005 / UF-006). Zone signing and offline validation: unknown RR
types as first class, a strict zone reader, canonical output, a zone
signer, an in-memory authority, and the validated answer on `Result`.
No API is removed. Two validation fixes change verdicts: RRSIGs outside
their validity window are now Bogus (UF-006), and RRsets whose members
differ in length now verify in canonical order (UF-005).

### Added

- The package entry point now exports the chain validator:
  `Verifier`, `VerifierOptions`, `Verdict`, `Result` and its types,
  `Resolver`, `Cache` / `MemoryCache`, the `Verifier*Error` classes,
  `ResolverResponse`, and the auth client (`AuthClient` and its
  errors). Earlier releases documented `import { Verifier } from
  '@dnsdata/core'` but did not export it.
- RFC 3597 unknown types (port of dnsdata-go UP-010). `StringToRRType` /
  `StringToRRClass` accept `TYPE<n>` / `CLASS<n>` (case-insensitive);
  new `RRTypeName` / `RRClassName` never throw. New
  `parse_generic_rdata`, `new_resource_record_from_rdata`,
  `ResourceRecord.generic_rdata`, `ResourceRecord.txt_strings`, and
  `format_generic_rdata` (the former `rfc3597`, which stays as an
  alias).
- `tests/testdata/rdata_roundtrip.json`: RDATA round-trip vectors
  shared byte for byte with dnsdata-go.
- `Zone.read_string_strict` and `DNSZoneParseError` (port of dnsdata-go
  UP-011): a master-file reader that rejects, with a line number, what
  `read_string` skips (unknown types or classes, relative owners without
  `$ORIGIN`, missing TTL, malformed or length-mismatched RDATA, types
  with no encoder, unsupported directives). The zone is left untouched
  on error; `read_string` is unchanged.
- `Zone.records_canonical`, `Zone.print_canonical` and
  `compare_canonical_names` (port of dnsdata-go UP-012): RFC 4034 §6
  canonical order (owner, type, class, RDATA octets) with exact
  duplicates removed. The DNSSEC helper of the same name now delegates
  to it with identical results; `print` is unchanged.
- Zone signer `signer` (port of dnsdata-go UP-013, `dnssec/signer`),
  exported as a namespace from the package entry point:
  `signer.generate_key` (algorithms 13, 14, 15, 8, 10, via Node
  `crypto`), `signer.new_key`, `signer.parse_pkcs8_pem` /
  `Key.pkcs8_pem`, `signer.parse_bind_private` (BIND `K*.private`,
  reusing `dnssec_key_loader`); `Key.ds` / `Key.anchor_ds` (digest
  types 2 and 4) and `signer.root_anchors` for a self-made root usable
  as the verifier's `trustAnchors`; `signer.build_nsec` and
  `signer.sign_zone` (KSK/ZSK split or CSK, NSEC chain, delegations and
  glue handled, RRSIG Labels per RFC 4034 §3.1.3 so the root and
  wildcards are right; the existing dot-counting `RRSig` constructor is
  unchanged). `sign_zone` returns a new zone, leaves its input alone,
  drops RRSIG / NSEC / NSEC3 / NSEC3PARAM before re-signing, and
  requires `inception` / `expiration` (the signer never reads the
  clock). Errors are `SignerError` and its subclasses
  `SignerKeyFormatError` / `SignerUnsupportedAlgorithmError`. Like the
  Go side, `sign_zone` and `build_nsec` register the bundled RR handlers
  themselves (the same, idempotent registration as
  `registerAllHandlers`), so they work without a prior
  `registerAllHandlers()` call. Tests cross-check keys, DS and signed
  zones with BIND's `dnssec-keygen`, `dnssec-dsfromkey`,
  `named-checkzone` and `dnssec-verify` when those are on `PATH`.
- In-memory authority `memory` (port of dnsdata-go UP-014,
  `resolver/memory`), exported as a namespace from the package entry
  point: `memory.new_authority(memory.with_zone(apex, zone), ...,
  memory.with_fault(name, qtype, rcode))` returns a `memory.Authority`
  implementing the verifier's `Resolver`. The deepest zone holding the
  name answers, and a DS query for an apex goes to the parent; it
  returns referrals (NS plus the signed DS or the NSEC proving none),
  RRsets with their RRSIGs, CNAME, DNAME, wildcard synthesis (owner
  rewritten to the query name, plus the next-closer NSEC), and NODATA /
  NXDOMAIN with their NSEC proofs; REFUSED outside every zone. Responses
  are fresh copies; the authority is immutable. NSEC3 proofs are not
  generated. Configuration errors are `memory.MemoryConfigError`.
  Validation under a private root needs no verifier change
  (`signer.root_anchors` → `trustAnchors`, the clock via `now`); tests
  and a documented example fix that use.
- `tests/testdata/signed/`: a signed private root, `test.` and
  `example.test.` with their BIND test keys, root anchors and expected
  verdicts, shared byte for byte with dnsdata-go and validated to the
  same nine verdicts.
- `Result.answer` (port of dnsdata-go UP-015): the RRset that was
  validated — each record's owner, TTL, class, type, presentation
  `value` and `rdata` (base64 of the RDATA octets the signature
  covered; RFC 3597 form and exact octets for types without a
  mnemonic) — with the RRSIGs over it that verified at the verifier's
  clock (`keyTag`, `algorithm`, `signer`, `labels`, and `inception` /
  `expiration` as RFC 3339 UTC strings). Set only when the verdict is
  `Secure`: after CNAME / DNAME hops it is the terminal RRset, for a
  wildcard answer the synthesised RRset at the query name. Consumers no
  longer need to query the name again. `Result` stays plain JSON and
  matches the Go JSON form; other results are unchanged. New types
  `Answer`, `AnswerRecord`, `AnswerSignature`.

### Fixed

- A value in `\# <len> <hex>` form is written verbatim by
  `get_wire_body` for any type, ahead of any handler. Previously
  TLSA / SMIMEA / SVCB / HTTPS / unknown RDATA received from the wire
  encoded to nothing, so a correctly signed RRset of those types
  validated as bogus. `get_handler` decodes such values by type.
- `DNSSecZone.sign_rr`, `find_rrsigs`, RRSIG presentation, NSEC / NSEC3
  bitmaps, `ResourceRecord.to_string` and the DoH / authoritative
  resolvers no longer throw on types or classes without a mnemonic.
- RRSIG digest target orders RRset members by RDATA alone and removes
  duplicate RRs (RFC 4034 §6.3, dnsdata-go UF-005). Previously the
  RDLENGTH prefix took part in the sort, so RRsets whose members differ
  in length (NS sets with names of different lengths, TXT, DNSKEY sets
  mixing key sizes) failed to verify against signatures made by other
  signers, and a duplicated record made its RRset unverifiable. A member
  that encodes to nothing now throws `DNSZoneRDataFormatError` instead
  of contributing an empty entry.
- The verifier enforces the RRSIG validity window against its clock
  (RFC 4035 §5.3.1, dnsdata-go UF-006). **Behaviour change:** an expired
  or not-yet-valid signature now yields `Bogus`; previously the `now`
  option of `VerifierOptions` was accepted and ignored, so such chains
  could validate as `Secure`. New `DNSSecZone.set_clock`; without it a
  `DNSSecZone` does not check the window, as before.

## [0.6.0] — 2026-05-20

Coordinated release with dnsdata-go v0.6.0 and mailsec-probe v0.6.0.
Skips v0.5.0: the sibling dnsdata-go used the v0.5.0-rc.1 tag during
UP-009 development and we jump directly to v0.6.0 to keep version
numbers aligned across the two libraries (the alignment is documented
in the CHANGELOG preamble).

### Changed (BREAKING)

- New `ResolverResponse` shape returned by both `DoHClient.resolve`
  and `AuthClient.resolve`: `{ records, ad, rcode }`. The AD bit and
  RCODE from the parsed wire header are surfaced verbatim so consumers
  no longer need to re-parse the wire message to recover them.
- Non-zero RCODE is no longer thrown as `DoHResponseError` /
  `AuthResponseError`. The resolver layer returns the parsed response
  as data; only transport- and parse-level failures come back as
  errors. Callers that need "any non-zero RCODE is fatal" should
  inspect `resp.rcode` themselves.
- `Resolver.query` (verifier transport) signature updated in lockstep
  to `Promise<ResolverResponse>`. The RCODE classification policy
  moves into `verifier/chain.ts:load_records`: RCODE 0 and 3
  (NXDOMAIN) are treated as "no records present" so the existing
  NODATA / NXDOMAIN proof paths handle them; any other non-zero RCODE
  raises `VerifierResolverError`.

Ports dnsdata-go UP-009.

## [0.4.0] — 2026-05-19

First tagged release of dnsdata-js. The history below back-fills
the milestones that landed before tagging started; future versions
will track changes incrementally.

### Added

- **`verifier`: pluggable `Cache` layer** ([#25](https://github.com/shigeya/dnsdata-js/pull/25), UP-008).
  New `Cache` interface and built-in `MemoryCache` attached via
  `VerifierOptions.cache`. The verifier consults the cache before
  every `Resolver.query` and stores successful responses (including
  NODATA, signalled by an empty array) back into it; resolver errors
  are never cached. Sharing one cache across `validate()` calls lets
  a batch run reuse root and TLD DNSKEY / DS rrsets. Mirrors
  `dnsdata-go` v0.4.0
  ([#21](https://github.com/shigeya/dnsdata-go/pull/21)).
- **Refactor to per-feature packages** mirroring `dnsdata-go`'s
  layout ([#18 P5 through P8](https://github.com/shigeya/dnsdata-js)):
  `packages/core/src/{types,wire,zone,dnssec,resolver,verifier}`
  with the legacy `lib/` shell drained.
- **Wildcard-synthesised positive answer support**
  ([#24](https://github.com/shigeya/dnsdata-js/pull/24), UP-006):
  digest target reconstruction (RFC 4035 §5.3.2) + next-closer
  non-existence proof (§5.3.4), `Result.wildcard` evidence field.
- **CNAME / DNAME chasing with worst-of verdict combination**
  ([#23](https://github.com/shigeya/dnsdata-js/pull/23), UP-005):
  alias-loop detection, `MAX_ALIAS_HOPS` cap, `AliasStep` records.
- **NSEC / NSEC3 negative-proof primitives**
  ([#22](https://github.com/shigeya/dnsdata-js/pull/22), UP-004):
  Insecure-delegation classification, leaf NODATA / NXDOMAIN proofs,
  six-state `Verdict`.
- **UDP + TCP authoritative-DNS client with TC fallback and failover**
  ([#21](https://github.com/shigeya/dnsdata-js/pull/21), UP-003).
- **DNS message wire-format parser + RDATA presentation decoders**
  ([#19](https://github.com/shigeya/dnsdata-js/pull/19), UP-002).
- **DNSSEC chain validator with pluggable Resolver, four-state
  Verdict, and JSON-friendly Result**
  ([#17](https://github.com/shigeya/dnsdata-js/pull/17), UP-001).

### Fixed

- **`MemoryCache` key separator: NUL byte → literal space**
  ([#26](https://github.com/shigeya/dnsdata-js/pull/26)) — typo in
  the original UP-008 commit. No functional impact; restores text
  diffability of `cache.ts`.
- **`get_wire_body` surfaces `DNSZoneRDataFormatError`**
  ([#15](https://github.com/shigeya/dnsdata-js/pull/15), UF-004) —
  previously swallowed the error and emitted nothing.
- **Typed enum-classification errors in `dns_type_table`**
  ([#16](https://github.com/shigeya/dnsdata-js/pull/16), UF-003) —
  callers can now `errors.is(err, DNSTypeUnknownError)` instead of
  catching bare `RangeError`.
- **RFC 1035 label / name length limits enforced**
  ([#14](https://github.com/shigeya/dnsdata-js/pull/14), UF-002).
- **`domain_name2wire` no longer corrupts underscore byte**
  ([#11](https://github.com/shigeya/dnsdata-js/pull/11), UF-001) —
  the `| 0x20` lowercase trick was flipping `_` (0x5F) into `~`
  (0x7F).

### Notes

This is the first release published as a Git tag + GitHub Release.
No npm publish yet. Consumers depending on this code are expected to
vendor or path-pin until an npm story is decided.

The lineage and sibling-implementation contract are documented in
[docs/SIBLING.md](docs/SIBLING.md); per-feature port-back history
lives in
[`dnsdata-go/UPSTREAM_FEEDBACK.md`](https://github.com/shigeya/dnsdata-go/blob/main/UPSTREAM_FEEDBACK.md).
