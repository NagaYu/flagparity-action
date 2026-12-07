# FlagParity Action — End User Licence Agreement (free use)

> **Version 1.0, 2026-12-07.** This agreement applies to the FlagParity Action published at
> <https://github.com/NagaYu/flagparity-action>, from its first release, `v1` (2026-12-07).
> It is the Action's own licence for free use. It is not the LICENSE of the FlagParity repository, which stays as
> published. It is **not legal advice** and has not been reviewed by a lawyer.

Copyright (c) 2026 Yuta Nagao. All rights reserved.

## 1. What this covers

This agreement covers use of the FlagParity GitHub Action (<https://github.com/NagaYu/flagparity-action>,
"the Action") without a valid paid licence key ("the free tier"). Use with a paid licence key is covered by
`LICENSE-PAID-TERMS.md`. Bundled third-party material keeps its own licence (`THIRD_PARTY.md`).

## 2. Permission

You may use the unmodified Action as a step in GitHub Actions workflows, in any repository, in the free tier.
This includes commercial use: the free tier may be used, free of charge, in repositories of companies and other
organisations and for commercial work, within the limits of §3.

You may keep and use what the free tier shows you (the job summary and annotations) to read and fix your flag
files.

## 3. Not permitted

- Using the free tier's output to gate: reading its job summary, annotations or logs in order to fail a job,
  block a merge or feed another tool. Gating and machine-readable output are paid features.
- Turning on paid features without a valid licence key, for example by modifying the Action, its licence check or
  its cache records, or by running a modified copy.
- Using the bundled FlagParity detector (`vendor/flagparity/`, `vendor/vectors/`) outside the Action. That is
  governed by the LICENSE of the FlagParity repository.
- Redistributing, selling or publishing the Action or a modified version of it, except as GitHub's own functions
  for public repositories allow.
- Removing or altering licence notices.

The Action's code is public, so these limits cannot be enforced technically; they are part of this agreement.

## 4. What the Action does with data

Without a licence key, the Action's own code makes no network request and stores nothing in your cache. It reads
the files you list, runs the bundled detector on them, writes the job summary and annotations, and deletes its
working files at the end of the step. (`actions/setup-python`, which the Action uses, may download Python onto the
runner.) What happens with a key is described in `README.md` and `LICENSE-PAID-TERMS.md` §9.

## 5. No warranty; limitation of liability

THE ACTION IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY ARISING FROM, OUT OF OR IN CONNECTION WITH THE
ACTION OR ITS USE.

## 6. Ending

This permission ends automatically if you break §3. It can be withdrawn for future versions of the Action.

## 7. GitHub Marketplace

The Action is not listed on GitHub Marketplace.

## 8. Contact

Until sales of paid licences start, contact us through the contact details at
<https://nagayu-portfolio.nagayu.workers.dev/en>. A dedicated support e-mail address will be provided when sales
start.
