"""
terms.py
========
Legal / compliance copy for Hypaspist, isolated in one file so a lawyer (or the
operator's counsel) can review and edit the wording without touching logic.

**This is not legal advice and has not been reviewed by counsel.** Deployment
requires a jurisdiction-specific legal review before going live. See
``docs/GO_LIVE_CHECKLIST.md``.

Bump :data:`TERMS_VERSION` whenever the text changes — the bot stores the
accepted version, so an edit forces every user to re-accept.
"""

from __future__ import annotations

from typing import Final

#: Version tag persisted alongside a user's acceptance. Change on any edit.
TERMS_VERSION: Final[str] = "2024-06-noncustodial-v1"

#: The headline non-custodial statement shown on the welcome screen.
NON_CUSTODIAL_DISCLAIMER: Final[str] = (
    "Hypaspist does not hold or manage your private keys. You retain 100% "
    "ownership and liability of your assets through your external wallet."
)

#: The full Terms & Risk disclosure presented behind an explicit "I Agree" gate.
TERMS_TEXT: Final[str] = (
    "Hypaspist — Terms & Risk Disclosure\n"
    "----------\n"
    "1. NOT FINANCIAL ADVICE. Hypaspist is a software tool, not an adviser, "
    "broker, or fiduciary. Nothing it shows is financial, legal, or tax advice. "
    "You trade entirely at your own risk.\n\n"
    "2. NON-CUSTODIAL. Hypaspist does not hold or manage your private keys and "
    "cannot move your funds. It builds *unsigned* transactions that you must "
    "review and sign in your own wallet. You retain 100% ownership and liability "
    "of your assets through your external wallet.\n\n"
    "3. REVIEW EVERY TRANSACTION. You are responsible for verifying the token, "
    "amount, fee, destination, and network fee before you sign. Signing is "
    "irreversible.\n\n"
    "4. MEMECOIN RISK. Memecoins are extremely volatile, frequently fraudulent, "
    "and can go to zero. You may lose your entire balance. Rug-pulls, honeypots, "
    "and liquidity removal are common.\n\n"
    "5. FEES. A flat fee (default 1%) is appended to each swap as a native-SOL "
    "transfer to the operator wallet inside the same transaction you sign.\n\n"
    "6. NO GUARANTEES. The software is provided \"as is\", without warranty of any "
    "kind. There is no guarantee of uptime, correctness, or profitability. Bugs, "
    "outages, and total loss of funds are possible.\n\n"
    "7. ELIGIBILITY. You confirm you are 18+ and legally permitted to trade "
    "crypto assets in your jurisdiction. You are responsible for your own "
    "regulatory compliance."
)

#: The age / jurisdiction checkbox confirmation line.
AGE_CONFIRMATION_LABEL: Final[str] = (
    "I confirm I am 18+ and legally allowed to trade in my country"
)
