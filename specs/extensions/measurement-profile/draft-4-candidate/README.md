# Draft-4 structural review candidate (not adopted)

Standalone additive directory for human review. The existing draft-1, draft-2, draft-3 checker and fixtures are unchanged. Pinned current fork base 02e6a544dfb851e3322e6ac8db3b4081a09528f3. The profile identifier is draft-4-candidate pending agreement. This is not a complete receiver or payment-validation implementation.

The review scope is a required permission grant reference (URI, digest, named grantor, timestamp no later than observation, scope matching the population pin), listing-only carrier guard, intent-only measurement unit for client-intent-nonce, resource denominator for resource checks, method digest readback for population mapping, mismatch leaves challenge correctness unmeasured; separate paid-delivery/output-match check IDs; timestamp status separate from verdict. The permission grant and external timestamp require genuinely independent authentication outside this standalone shape checker. The fixtures use a public synthetic test key only. Raw payment evidence, actual cryptographic timestamp verification, full observational count reconstruction, authority and actual payment/settlement are not measured or inferred. Existing signed records are never relabelled.

Run from this directory:
  node verify-history.mjs
  node verify-frozen.mjs

28 historical fixtures preserve stated verdicts; 32 new signed TEST-only fixtures exercise structural gates. Historical source byte hashes include the current key set (three public entries, original two unchanged). New fixture records carry no live keys or real customer data. A correct synthetic signature and valid shape never express action authority.
