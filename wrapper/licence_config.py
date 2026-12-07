"""The MoR constants the Action is built with (BUSINESS-PHASE1-DESIGN.md §2.2; T-5, J-48).

This module is the only place the verification endpoint and the public Polar identifiers are set. They are
constants of the build: no Action input and no environment variable changes them (J-48). The only endpoint
wired in is Polar production; the sandbox is T-8.

ORGANIZATION_ID and BENEFIT_ID are public identifiers (§2.2), set by T-9 (BZ-11) from the owner's Polar
organisation "FlagParity" (product and licence-key benefit created 2026-11-29 after C1; values read from the
dashboard 2026-11-30). Every verification request sends exactly these two values with the key. Were either one
missing or not a UUID, the adapter would refuse to send any request (MISCONFIGURED / config_organization_id or
config_benefit_id) and by §2.1 / §2.5 row 9 a run with a key would be PAID_UNVERIFIED with the "Action-side
problem" warning (J-55). Publication (T-10) requires both to be set.

The local tests run a copy of the Action in which this one file is replaced (base URL = a fake server on
127.0.0.1, test identifiers); the tests check that the copy differs from this tree in this file only.
"""
from . import polar

PROVIDER = polar.PROVIDER
BASE_URL = polar.PRODUCTION
ORGANIZATION_ID = "f87072bf-f8f4-4eac-9a7d-856f46d5bebe"  # T-9 (BZ-11)
BENEFIT_ID = "d16a1a6b-0a36-4d98-b99a-f876276f32ee"       # T-9 (BZ-11)


def adapter():
    return polar.PolarAdapter(BASE_URL)


def provider_ref():
    return {"organization_id": ORGANIZATION_ID, "benefit_id": BENEFIT_ID}
