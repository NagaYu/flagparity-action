# FlagParity Action — Paid Licence Terms

> **Version 1.0, 2026-12-07.** These terms apply to paid licences for the FlagParity Action published at
> <https://github.com/NagaYu/flagparity-action>, from its first release, `v1` (2026-12-07).
> They are **not legal advice** and have not been reviewed by a lawyer. Statements about how the Action behaves
> describe the released version (see `README.md`).

Version: 1.0, 2026-12-07. The version shown at checkout is the one that applies (§15.1).

## 1. Parties, acceptance and definitions

1.1 These terms are between the copyright holder of FlagParity, Yuta Nagao ("**we**", "**us**"), and the person
or organisation that buys a licence ("**you**"). Licences are sold through a merchant of record
(Polar), which is the seller of record for the purchase. By completing the purchase you accept these
terms.

1.2 Definitions.

- "**Action**": the FlagParity GitHub Action, major version 1 (`v1.x` releases) published at
  <https://github.com/NagaYu/flagparity-action>, including the bundled FlagParity detector and its other bundled
  files.
- "**Licence key**": the key issued to you for the purchase.
- "**Account**": one GitHub organisation account or one GitHub personal account, named by you at checkout by
  its GitHub account name (the owner name, as in `github.com/<owner>/<repository>`).
- "**Paid features**": the parts of the Action that work only with a valid licence key, as described in
  `README.md`: more than 3 files, globs, `scan: repo`, `include` / `exclude` / `max-files` / `max-file-bytes`;
  the gate (exit codes 1 and 2); the verdict JSON, SARIF, JUnit and scan-manifest files and the paid step
  outputs; annotations without the free tier's cap.
- "**Term**": 12 months from the date of purchase.
- "**Outputs**": files, annotations, summaries and step outputs the Action produces.

## 2. Licence grant

2.1 During the Term we grant you a non-exclusive, non-transferable, non-sublicensable licence to use the paid
features of the unmodified Action, as a step in GitHub Actions workflows of repositories owned by the Account.
There is no limit on the number of repositories, workflows or runs of the Account.

2.2 You may keep and use the Outputs, during and after the Term (§4.3).

2.3 Everything not expressly granted is reserved. Use of the FlagParity detector outside the Action is governed by
the LICENSE of the FlagParity repository, not by these terms. The free tier is governed by `EULA.md`.

## 3. Supported versions

3.1 The Action 1.x supports flag definition files for **flagd up to v0.19.x, Flipt up to v2.14.x and GO Feature
Flag up to v1.59.x**, as modelled by the semantics listed in the FlagParity detector's README (flagd generations
G1 to G3; Flipt servers before and from v2.9.0 and the Flipt client engine; GO Feature Flag before and from
v1.32.0). These are the versions whose sources were read for the model (flagd v0.19.0, Flipt v2.14.2, GO Feature
Flag v1.59.1).

3.2 Behaviour of later versions is outside these terms: we have no obligation to model it. Support for later
versions may be offered as a new major version under a separate licence; this is not a promise that it will be.

3.3 Where a README describes a supported range open-endedly (for example "flagd ≥ v0.18"), that describes the
function of the software; §3.1 defines what these terms cover.

The Flipt v2 semantics were re-implemented after reading Flipt's source under the Fair Core License
(FCL-1.0-MIT; the source is not bundled), and the Flipt v1 semantics after reading GPL-3.0 source. Whether selling
the paid features is a "Competing Use" under the FCL, or carries any other obligation from those licences, has not
been assessed.

## 4. Term, expiry and renewal

4.1 The licence starts on the date of purchase and ends at the end of the Term. It does not renew automatically.
To continue, you buy a new licence (a new licence key) and replace the secret.

4.2 When the Term ends, your right to use the paid features ends. The Action's technical behaviour does not extend
it. In particular, the following are courtesies of the implementation, not rights:

- the 14-day grace period after the expiry date, during which the paid features stay on with a warning;
- the 24-hour use of a cached verification result;
- "fail-open": when the licence service cannot be reached or answered unreadably, the Action keeps the paid
  features on (`PAID_UNVERIFIED`), unless a cached record shows the licence expired more than 14 days earlier.
  On a runner that never reaches the licence service, this can technically continue after the Term ends.

We may change these behaviours in later releases. A change that shortens them does not apply during a Term
already purchased: for that Term, the behaviours above stay as they are. The shorter behaviour applies from the
next Term (a licence bought after the change), and we announce the change at least 30 days in advance.

4.3 Outputs produced during the Term may be kept and used after it ends.

## 5. The licence unit

5.1 One licence covers one Account and the repositories it owns.

5.2 You may not use the licence key under another account, share it with others, sell or transfer it, or
sublicense it. The Action does not enforce this technically (it does not register runners or accounts); it is a
contractual obligation.

## 6. Restrictions

You may not, and may not help others to:

- modify the Action, its licence check or its cache record (for example, by forging or editing the
  `flagparity-lic-v1-` cache entries) to use paid features without a valid licence key, or to keep them after the
  Term;
- use the paid features through a modified copy of the Action;
- remove or alter licence notices.

The Action's code is public, so these restrictions cannot be enforced technically; they are part of the licence.

## 7. Fixes

7.1 We accept reports of false findings and missed findings for files within the supported versions (§3).

7.2 We do not promise whether or when a reported problem will be fixed. A fix, if made, is included in a regular
1.x release published during the Term; we do not provide individual patches.

7.3 Until sales start, reports go to the contact details at <https://nagayu-portfolio.nagayu.workers.dev/en>. A
dedicated support e-mail address will be provided when sales start. If the Action is listed on GitHub Marketplace,
the listing page gives the same contact.

## 8. Security vulnerabilities

8.1 If we learn of a vulnerability in the Action itself (its own code, the bundled files, or the pinned versions of
the third-party Actions it uses), we will consider a response. We do not promise a deadline.

8.2 Your environment, your runners, GitHub, the merchant of record and the licence service are outside this
section.

## 9. Data

9.1 We operate no server for the Action and receive no data from it. The merchant of record keeps, for each
licence key, the number of verifications and the time of the last one, where we can see them.

9.2 With a licence key, the Action sends the licence service of the merchant of record the key, our seller
identifier and the product's benefit identifier, with the `User-Agent` `flagparity-action`, and nothing else
about you or your repositories. Without a key, the Action's own code sends nothing. From the answer, only the
key's status, benefit identifier and expiry date are read; the rest is discarded.

9.3 The Action stores a verification record in your repository's GitHub Actions cache. It holds a hash of the key
(not the key), the provider name, the state, the last answer, when it was checked, when the key was last valid,
and the expiry date. The job summary shows the first 8 hex digits of the key's hash.

9.4 The merchant of record processes your purchase and payment data under its own terms and privacy policy
(<https://polar.sh/legal/privacy-policy>).

## 10. No warranty; limitation of liability

10.1 THE ACTION IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT. Findings can be wrong or
missing; the FlagParity README lists what has and has not been measured.

10.2 We are not liable for the results of your CI, including failures caused by a missed finding, a false
finding, or a gate that fails or passes when it should not.

10.3 To the extent we are liable despite §10.1 and §10.2, our total liability is limited to the amount you paid for
the licence.

## 11. Refunds

11.1 Within 14 days of the purchase you can ask for a refund for any reason, through the merchant of record's
refund process. Whether the merchant of record revokes the key itself on a refund has not been verified.

11.2 A refunded licence key is revoked, and the licence ends. After revocation, a run can stay on the paid features
for up to 24 hours (a cached result) or while the licence service cannot be reached (§4.2); this does not extend the
licence.

## 12. Termination

12.1 If you breach these terms (for example by circumventing the licence check, sharing the key, or using it for
another account), we may end the licence by notice and revoke the licence key.

12.2 On termination, you must stop using the paid features. §4.3, §10 and this §12 survive.

## 13. Third-party material

The bundled PyYAML (MIT licence) and the third-party Actions the Action uses (`actions/setup-python`,
`actions/cache`, MIT licence) remain under their own licences, listed in `THIRD_PARTY.md`. Nothing in these terms
limits your rights under those licences.

## 14. Governing law and venue

14.1 These terms are governed by the laws of Japan.

14.2 Disputes arising from or in connection with these terms are to be brought before the courts of Japan.

14.3 These terms are written in English. The English text is binding; any translation is for convenience only.

## 15. Changes and entire agreement

15.1 The version of these terms shown at checkout applies to that purchase for its Term. Later versions apply only to
later purchases.

15.2 These terms, with `EULA.md` for the free tier, are the whole agreement about the Action between you and us.
