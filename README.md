# crypto-lab-pki-chain

## What It Is

This browser-native lab demonstrates Public Key Infrastructure (PKI) certificate chain trust using real WebCrypto ECDSA P-256 signatures. A Root CA signs an Intermediate CA certificate, which in turn signs a Leaf certificate; every signature is verified in-browser using `crypto.subtle`. The demo also covers Certificate Transparency (CT) — an append-only Merkle log where certificates are submitted and inclusion proofs are generated and verified using SHA-256. Authentication depends on the CA signatures and the client’s trust policy; a successful signature check alone cannot establish that issuance was legitimate.

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement][joint]

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography

## When to Use It

- **Learning TLS certificate chain validation** — the demo shows how browsers verify each link before trusting a server's identity.
- **Auditing a custom certificate validator** — the tamper and revocation controls expose exactly which checks a validator must pass.
- **Understanding CT monitoring** — useful when building a certificate log monitor or implementing CT client-side verification.
- **Studying CA compromise blast radius** — the intermediate and root compromise scenarios separate valid signatures, policy distrust, stolen keys, and identities an attacker can impersonate.
- When you need peer-to-peer trust without a central authority, prefer web-of-trust or decentralized PKI (e.g., DANE); hierarchical PKI is the wrong model for that.
- Do NOT treat this as a production PKI or certificate validator — it is a browser teaching demo, not a hardened CA or TLS stack.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-pki-chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)**

The demo provides six interactive exhibits:

1. **The Chain** — inspect the Root → Intermediate → Leaf certificates; selecting a link plays a short **sign / verify** flow showing the issuer's *private* key signing the subject's fields and the issuer's *public* key verifying, making the sign-with-private / verify-with-public asymmetry concrete.
2. **Chain Validation** — real WebCrypto verification of every link. The **Tamper / Repair** buttons toggle a single signed field so you can flip a link between PASS and FAIL; a **cause → effect** panel shows the exact bytes appended to the signed payload and anchor-links to the specific validation step those bytes broke. Revocation evidence is shown separately from the relying-party decision: missing, unknown, and stale results are never green evidence even when the selected fail-open policy accepts the chain. A supplied response with an invalid signer is rejected under either policy. Choose strict policy to require current authenticated good evidence for both non-root certificates.
3. **Trust Stores** — the same cryptographically valid chain accepted or rejected depending on Browser / OS / Application trust roots.
4. **CA Compromise** — mark a CA as compromised and watch its subtree fall. A per-link contrast table shows that **signatures still verify** (the math is untouched) while a client that learns of the theft **should distrust** the affected links — the opposite of the tamper case, where a signature genuinely fails. The validator of Exhibit 2 is not told about the theft, so its verdict does not change. A second experiment builds two sibling intermediates and actually signs a certificate for B’s hostname with A’s stolen key. Both the legitimate B path and the forged A path validate without a name constraint; a root-signed DNS constraint on A blocks the forgery while preserving legitimate issuance. See [architecture details](docs/sibling-compromise.md).
5. **Certificate Transparency** — submit certificates to a simulated append-only log and see the **actual RFC 6962 Merkle tree drawn as a node diagram**. Clicking a leaf (or *Inclusion Proof*) highlights the target leaf, lights up exactly the `log₂(n)` audit-path sibling hashes needed to rebuild the root, dims the rest, and shows the recomputed root next to the log's stored root so `verify=true` reads as *these two hashes match*. Consistency proofs and misissuance monitoring run on the same live log.
6. **PQ Migration** — compare classical P-256, ML-DSA, and hybrid post-quantum signature footprints drawn to scale, with each bar tagged **measured** (computed live from this lab's chain) or **reference** (FIPS 204 spec value).

A Python **Challenge** follows the exhibits. Students predict which chains the validator accepts.

A **Reset lab** button restores every scenario to its defaults, and **CRL** / **OCSP** checkboxes simulate leaf revocation. Exhibit 2 also compares no response, current issuer-signed good responses, an authentic but stale leaf response, and a response signed by the wrong key. The signatures cover fixed-order JSON using WebCrypto ECDSA P-256; these are not RFC 6960 DER messages or a production OCSP client. The response scenario covers both leaf and intermediate certificates; the CRL and revoked status checkboxes remain unsigned teaching inputs. The default fail-open choice illustrates acceptance without positive evidence, not verified non-revocation.

Ordinary submissions issue a new serial and sign it with the demo intermediate CA. An inclusion proof covers the submitted JSON entry. Verifying that proof alone does not validate the certificate or its issuer. The separate monitor checks for an unexpected issuer name.

RFC 5280 §§6.1–6.1.1 treat the trust anchor as an input to path validation. This example adds explicit validity and self-signature checks to the root fixture and checks the intermediate and leaf separately.

The Merkle tree hashing follows RFC 6962 §2.1 — leaves prefixed with `0x00`, interior nodes with `0x01`, and trees split at the largest power of two with no lone-node duplication — so inclusion and consistency proofs are the same compact `O(log n)` artifacts a real CT log produces, not a recomputation over the whole log.

## Challenge: Which Chains Are Accepted?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-pki-chain/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| six visits, each with the policy of the client, the CA key that was stolen, if any, and up to two OCSP responses with their status, signer and times | a list of six answers: `True` if the validator accepts the chain, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes real certificates and signed responses, also with the stolen key, and calls `validateChain`, the validator of exhibit 2.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It judges the evidence for both certificates and then applies the policy. |
| The starter, which answers `False` for everything | none | In every game at least two chains are accepted. |
| A program that asks about the leaf only | none | In every game the evidence about the intermediate changes a verdict. |
| The best guess without the facts | 1 in 50 | The answers are drawn first, and the 50 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The client is not told about a theft. The game shows that signatures made with a stolen key still verify, and that revocation helps only through evidence that reaches the client.

The rules of the game are in `src/challenge/which-chains-are-accepted.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `pki-chain-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python's standard library has no signatures, so the kit has a small Schnorr signature of its own. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Trust anchor mismatch** — different operating systems and browsers ship different root CA bundles; a certificate trusted by Chrome may be rejected by an embedded application that pins its own trust store.
- **CA compromise blast radius** — key theft does not invalidate existing signatures or reveal descendant private keys. Policy can distrust an issuer’s subtree, but an unconstrained still-trusted issuer can also mint accepted impersonations of names served by a sibling. Signed name constraints must be enforced by the client. This lab implements a DNS-only subset, not complete X.509 path validation.
- **CRL and OCSP freshness** — signed status is only useful when it is current and from an authorized source. A valid signature on an old status does not establish current status. This lab demonstrates the difference with a directly issuer-signed JSON OCSP toy; it does not parse or authenticate CRL files.
- **CT log split-view attack** — a misbehaving log can show different views to different monitors, and verifying proofs does not catch it: inside each view nothing was rewritten, so every inclusion and consistency proof it hands out verifies. Detection comes from comparing signed tree heads across observers; two conflicting heads for one log are the proof of misbehaviour (RFC 6962 §5, §7.3). This lab generates and verifies proofs against one view, so it shows the limit rather than the detection.
- **Signature algorithm selection** — this lab configures ECDSA with P-256 and SHA-256. [RFC 9846 §4.2.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.2.3) defines that pairing as the TLS scheme `ecdsa_secp256r1_sha256`. The ECDSA API specifies the curve and hash separately.

## Real-World Usage

### Certificate issuance: where trust can fail

The [case study near the top of the live lab](https://systemslibrarian.github.io/crypto-lab-pki-chain/#certificate-issuance) connects certificate validation to unauthorized issuance. A client must validate the requested hostname and certificate path, and the server must prove possession of the matching private key. If an attacker obtains an accepted certificate for the target hostname and controls its matching key, intercepted or redirected connections can authenticate the attacker even though the legitimate server's key remains secret.

On October 6, 2026, Google reported that hijacks of the `.gh`, `.sl`, and `.as` registries enabled unauthorized certificates for domains belonging to Google and other organizations. Its report did not attribute the incident to compromised Google systems or wrongdoing by the issuing CAs. The case illustrates how compromised domain-control evidence can undermine otherwise valid signatures. CT monitoring can expose unexpected issuance; revocation and client-side blocking are separate response mechanisms. The lab's stolen-CA-key experiment illustrates a different route to impersonation; it does not reproduce these registry hijacks.

Sources:

- [Dan Goodin, Ars Technica: Hackers obtain counterfeit TLS certificates for Google and other large services (October 6, 2026)](https://arstechnica.com/security/2026/10/hackers-obtain-counterfeit-tls-certificates-for-google-and-other-large-services/).
- [Chrome Secure Web and Networking Team: Chrome's Response to Recent ccTLD Registry Hijacks (October 6, 2026)](https://blog.google/security/chromes-response-to-recent-cctld-registry-hijacks/) — primary incident report.
- [RFC 9846 §4.5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2) (TLS 1.3; obsoletes RFC 8446, where this was §4.4.3) — TLS proof of private-key possession; [RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6) — service-identity verification.
- [How CT works](https://certificate.transparency.dev/howctworks/) — public logs and monitoring.
- [RFC 6960 §§2.2, 2.4 and 4.2.2.1–4.2.2.2 (June 2013)](https://www.rfc-editor.org/rfc/rfc6960) — OCSP good/revoked/unknown, authorized responders and response freshness. A signed response from the direct issuer is one permitted authority case; the lab does not model delegated responder certificate authorization.

### Where these mechanisms are used

- **Let's Encrypt** — ISRG Root X1 and Root X2 are examples. See its [live certificate inventory](https://letsencrypt.org/certificates/) for active roots, intermediates and alternate chains, and its [CT log documentation](https://letsencrypt.org/docs/ct-logs/) for its logging practice.
- **Browser CT policy** — [Chrome](https://googlechrome.github.io/CertificateTransparency/ct_policy.html) and [Apple](https://support.apple.com/en-us/103214) set conditions for acceptable SCTs and permitted delivery methods. An SCT promises inclusion on the log’s schedule. A Merkle inclusion proof verifies membership under a particular root. The teaching log inserts entries immediately.
- **ACME protocol** — [RFC 8555 §§7.4.2 and 9.1](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2) automates issuance and delivery of a certificate chain. The root, intermediate and leaf shown here are one example topology.
- **Separate ACME accounts, one domain.** With ordinary `dns-01`, both accounts use `_acme-challenge.example.org`. [DNS account label draft-06, §3.2](https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-account-label-06#section-3.2) defines `dns-account-01`, which gives each account its own validation name so an operator can delegate them independently. The IESG approved the draft on 3 December 2026 for publication as a Proposed Standard; it was still in the RFC Editor queue on 17 December. This changes evidence of DNS control before issuance. It does not change how clients validate a certificate chain or protect against a compromised registrar or registry.
- **Mozilla NSS / Firefox** — maintains an independent root CA trust store (distinct from the OS store), demonstrating exactly the trust-store divergence shown in Exhibit 3.

## Chrome CA-key policy — reviewed 12 December 2026

**OFFICIAL ACTION:** from **15 March 2027**, Chrome intends to reject chains to a Chrome Root Store root if any CA key uses ECDSA P-256. The check includes roots, intermediates and cross-certificates. Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded. Affected sites show a full-page certificate warning. See the [announcement][chrome] and [Root Program clarification][chrome-scope].

This lab’s **Root CA and Intermediate CA both use P-256**. Either would trip the rule in an equivalent public Chrome Root Store chain. Its **P-256 Leaf key** would not trip the CA-key rule by itself. A replacement example is a P-384 root signing a P-384 intermediate that signs the leaf: no CA key in that example uses P-256. All other certificate requirements still apply, and Chrome prefers CNSA 1.0 replacement chains. The existing teaching chain stays unchanged.

The Browser, OS and Application trust stores in this lab are synthetic. Its ACCEPTED result describes the lab’s selected checks, not Chrome’s trust decision. The static policy panel does not add a Chrome policy check to the validator. A forged signature from an unconstrained, still-trusted CA could authorize certificates for arbitrary site names, subject to the client’s other checks; a leaf key represents one certificate holder. This explains the reach of a CA-key policy without identifying an undisclosed attack.

WebCrypto support and signature size do not establish browser acceptance. The P-256 size profile is a measured teaching example, not a claim of a universal WebPKI baseline. The December announcements do not publish a P-256 attack.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-pki-chain
cd crypto-lab-pki-chain
npm install
npm run dev
```

## Tests

A cryptography lab should prove its own crypto, so the math is covered by an executable test suite (`src/pki.test.ts`, `src/ct.test.ts`) that runs in CI before every deploy:

- **Chain validation** — a well-formed chain with the default fail-open policy is accepted but its missing revocation evidence is marked inconclusive; tampering any signed field breaks that link's signature; an unknown trust anchor is rejected.
- **Intermediate validity** — genuinely root-signed expired and not-yet-valid intermediates fail the core validator while their signatures and the root/leaf dates still pass. Inclusive `notBefore`/`notAfter` boundaries and a currently valid intermediate pass; a reversed interval fails. All three certificates use one validation instant, with an explicit intermediate date step ([RFC 5280 §6.1.3(a)(2)](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.3)). This remains the lab's simplified JSON certificate model, not a complete RFC 5280 implementation.
- **Narrow-screen validation** — normal and tampered states fit 320px, 380px and desktop viewports. The signature/trust table retains its columns in a focusable horizontal scroll region; scope identifiers can wrap instead of widening the page.
- **Revocation** — CRL and OCSP revocation each reject the chain. Tests separate missing evidence, unsigned toy good status, current issuer-signed good, signed-but-stale good, and a wrong signer under fail-open and strict policies. Browser checks confirm the learner sees evidence status and policy verdict separately.
- **CA compromise** — root compromise distrusts the whole subtree; intermediate compromise spares the root.
- **RFC 6962 Merkle proofs** — inclusion and consistency proofs verify for every leaf and every `old < new` size up to eight, stay `O(log n)` in size, and are rejected when any root or proof node is corrupted.
- **Drawable tree fidelity** — the tree rendered in Exhibit 5 recomputes to the same root as the log, and the sibling hashes it highlights on the audit path are exactly the RFC 6962 proof hashes — so the visualization can never light up a fabricated path.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Publishing requests

`npm run deploy` requests the existing `pages.yml` workflow at `main`.
The workflow retains its full type, unit, build and browser gates. A successful
request is not evidence of publication; inspect the run and actual public site.
Failed requests retain their nonzero exit status.

## Research scope review — November 2026

Sebastian Paul, Yulia Kuzovkova, Norman Lahr and Ruben Niederhagen, *Mixed Certificate Chains for the Transition to Post-Quantum Authentication in TLS 1.3* (2021), https://eprint.iacr.org/2021/1447: the PQ size comparison is conceptual. Robust dual-signature authentication requires AND verification with message/identity/key binding; OR acceptance fails through a broken component. Mixed certificate chains are a different migration mechanism. Source: https://eprint.iacr.org/2021/1447 (pp. 1–4).

**Standards reviewed 12 December 2026:** Chrome’s December announcement and Root Program clarification were checked for CA-key scope; the new policy panel is separate from the synthetic validator. RFC 8446 (TLS 1.3) was obsoleted by RFC 9846 in July 2026. The Certificate Verify citation above now points to [RFC 9846 §4.5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2), which carries the same proof-of-possession text that RFC 8446 held in §4.4.3. Source: https://www.rfc-editor.org/info/rfc8446. The Let's Encrypt usage note was rewritten against Let's Encrypt's certificates, integration-guide and CT-logs pages, the Chrome and Apple CT policies, and CA/Browser Forum TLS BR 2.3.1 (4 October 2026): its CA keys are RSA 4096 / ECDSA P-384 (roots) and ECDSA P-384 / RSA 2048 (intermediates), not P-256, and the two-SCT minimum is browser policy rather than a Baseline Requirement.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **X.509 certificate profile.** D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, W. Polk. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. RFC 5280, RFC Editor, 2008. [doi:10.17487/RFC5280](https://doi.org/10.17487/RFC5280). The certificate and validation profile behind the trust-chain model.
- **Service identity.** P. Saint-Andre, R. Salz. Service Identity in TLS. RFC 9525, 2023. [doi:10.17487/RFC9525](https://doi.org/10.17487/RFC9525). The identity-matching rules used with TLS certificates.
- **Attacks on certificate validation code.** C. Brubaker, S. Jana, B. Ray, S. Khurshid, V. Shmatikov. Using Frankencerts for Automated Adversarial Testing of Certificate Validation in SSL/TLS Implementations. IEEE Symposium on Security and Privacy, 2014. [doi:10.1109/sp.2014.15](https://doi.org/10.1109/sp.2014.15). Differential testing with randomly mutated certificates found 208 discrepancies between TLS libraries, including validators that let any server with a version 1 certificate act as a rogue certificate authority for any domain. These are the basicConstraints and other extension checks that the Scope section says this lab’s JSON certificates leave out.
- **Certificate Transparency version 1.** B. Laurie, A. Langley, E. Kasper. Certificate Transparency. RFC 6962, 2013. [doi:10.17487/RFC6962](https://doi.org/10.17487/RFC6962). The original CT protocol specification cited by the transparency exhibit.
- **Online certificate status.** S. Santesson, M. Myers, R. Ankney, A. Malpani, S. Galperin, C. Adams. X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP. RFC 6960, RFC Editor, 2013. [doi:10.17487/RFC6960](https://doi.org/10.17487/RFC6960). Defines OCSP response status, freshness and authorized responders. The lab uses directly issuer-signed JSON teaching responses, not the RFC’s DER wire format.
- **Revocation checking in browsers.** J. Larisch, D. Choffnes, D. Levin, B. M. Maggs, A. Mislove, C. Wilson. CRLite: A Scalable System for Pushing All TLS Revocations to All Browsers. IEEE Symposium on Security and Privacy, 2017. [doi:10.1109/sp.2017.17](https://doi.org/10.1109/sp.2017.17). Explains why no major browser fully checked revocation, since CRLs, OCSP and stapling were each incomplete, insecure, slow to update or not private, and pushes all revocations to clients so they can fail closed when status is unavailable: the fail-open and strict policies of Exhibit 2.
- **Automated certificate issuance.** R. Barnes, J. Hoffman-Andrews, D. McCarney, J. Kasten. Automatic Certificate Management Environment (ACME). RFC 8555, RFC Editor, 2019. [doi:10.17487/RFC8555](https://doi.org/10.17487/RFC8555). The issuance and certificate-chain delivery protocol discussed under Real-World Usage. The lab does not run an ACME client or server.
- **Survey of the HTTPS certificate trust model.** J. Clark, P. C. van Oorschot. SoK: SSL and HTTPS: Revisiting Past Challenges and Evaluating Certificate Trust Model Enhancements. IEEE Symposium on Security and Privacy, 2013. [doi:10.1109/sp.2013.41](https://doi.org/10.1109/sp.2013.41). Surveys and categorizes prominent security issues with HTTPS and its certificate trust model, and compares proposals for strengthening the certificate infrastructure: background for the trust-store and CA-compromise exhibits.
- **Curve status · Dec 2026.** Crypto Lab. Curve status · Dec 2026: shared dated notice and source links. Reviewed 31 December 2026. [Dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md). Shared dated policy, advisory and reporting sources behind the curve status notice on this page.
- **Chrome’s HTTPS announcement.** Google Chrome. Policy announcement on the Google blog, 3 December 2026. [Chrome announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/). CA-key scope and replacement chains, the policy explained in the Chrome policy panel.
- **Chrome Root Program clarification.** Chrome Root Program. Clarification of the CA-key policy scope, CCADB public discussion list, 11 December 2026. [Root Program scope](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o). The leaf-key and private-PKI exceptions to the CA-key rule.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Web of Trust](https://systemslibrarian.github.io/crypto-lab-web-of-trust/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [PQ Rotation](https://systemslibrarian.github.io/crypto-lab-pq-rotation/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
