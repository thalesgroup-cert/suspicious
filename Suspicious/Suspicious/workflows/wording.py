"""What a text asks for: payment, credentials, urgency, in English and French. Pure: fixed patterns, no repetition
inside a repetition, so a text written to stall them cannot. The caller bounds the length.

The patterns are written without accents, and read a text with its accents removed. A request is a verb and what it acts
on ("verify your account"), so that a notice ("your password was changed") does not match.
"""
from __future__ import annotations

import re
import unicodedata

from common.visible_text import strip_invisible

# at most two words of the same clause between a verb and what it acts on; a word starts after a space, so no backtracking
_NEAR = r"(?: [^ .!?;:,]+)?(?: [^ .!?;:,]+)? "
_ADVERB = r"(?: (?!(?:not|never|pas|jamais)\b)[a-z]+)?"

_PATTERNS = {
    "payment": (
        rf"\b(?:pay|settle){_NEAR}(?:invoice|bill|balance|amount|fee)\b",
        rf"\b(?:make|send|process|arrange|authori[sz]e|initiate|release){_NEAR}(?:payment|transfer|wire)\b",
        rf"\b(?:transfer|wire){_NEAR}(?:funds|money|amount|eur|euros?|usd|dollars|gbp)\b",
        r"(?<!\bno )\b(?:unpaid|overdue|outstanding) (?:invoice|balance|payment)\b",
        rf"\binvoice{_NEAR}(?:to pay|to be paid|overdue|unpaid|outstanding|is due)\b",
        r"(?<!\bno )\bpayment (?:is )?(?:required|due|overdue|needed)\b",
        r"\bupdate your (?:payment|billing) (?:details|information|info|method)\b",
        r"\b(?:new|updated) (?:bank|banking|bank account) details\b|\bnew bank account\b",
        rf"\b(?:buy|purchase|get|send|need|pick up){_NEAR}(?:(?:google play|itunes|apple|amazon|steam) )?gift ?cards?\b",
        r"\b(?:update|change|changed|updated) (?:the|my|our|your) (?:bank|banking) (?:details|account|information)\b",
        r"\bbank(?:ing)?(?: account)? (?:details|account|information) (?:has|have) (?:been )?(?:changed|updated)\b",
        r"\bcoordonnees bancaires (?:ont|a) (?:change|ete (?:modifiees|changees|mises a jour))\b",
        r"\biban\b",
        rf"\b(?:payer|payez|regler|reglez|acquitter|acquittez){_NEAR}(?:facture|montant|solde|somme)\b",
        r"\bproced(?:er|ez) (?:au|a un) (?:paiement|reglement|virement)\b",
        rf"\b(?:effectuer|effectuez|effectuiez|effectues|faire|faites|fassiez|fasses|realiser|realisez|realisiez|executer|executez){_NEAR}(?:virement|paiement)\b",
        rf"(?<!\baucune )\bfacture{_NEAR}(?:a payer|a regler|impayee|en souffrance|echue)\b",
        rf"\b(?:acheter|achetez|achetes|achetiez|besoin){_NEAR}cartes? cadeaux?\b",
        r"\b(?:nouvelles coordonnees bancaires|nouveau rib|nouvel iban|nouveau compte bancaire)\b",
    ),
    "credentials": (
        rf"\b(?:verify|confirm|validate|update|unlock|reactivate|restore|secure|recover) your{_NEAR}"
        r"(?:account|mailbox|credentials|password|identity|log ?in)\b",
        # an e-mail address only right after "your": "confirm your attendance by email" asks for nothing
        r"\b(?:verify|confirm|validate|update|unlock|reactivate|restore|secure|recover) your (?:[^ .!?;:,]+ )?"
        # and only where the phrase ends or goes on about the address itself, not "your email client"
        r"e-?mail\b(?=$| ?[.,;:!?)]| (?:address|account|to|now|below|here|before|using|via|by [a-z]+ing)\b)",
        # the end of a list: "your name, account and password"
        r"\b(?:verify|confirm|validate|update) your [^.!?;:]{0,40}?\b(?:and|or) (?:your )?(?:password|credentials)\b",
        r"\b(?:verifiez|confirmez|confirmer|validez|valider) (?:votre|vos) [^.!?;:]{0,40}?\b(?:et|ou) (?:votre )?mot de passe\b",
        r"\b(?:reset|change|enter) your (?:password|credentials)\b",
        rf"\b(?:sign|log)[ -]?(?:in|on)(?:to)?{_NEAR}(?:your{_NEAR}(?:account|mailbox)|to (?:verify|confirm|secure|restore))\b",
        r"\bpassword (?:will expire|expires|has expired|is about to expire)\b",
        rf"\b(?:verifiez|verifier|confirmez|confirmer|validez|valider|actualisez|mettre a jour|mettez a jour|reactivez|"
        rf"reactiver|securisez|debloquez|reinitialisez|reinitialiser|modifiez|saisissez) (?:votre|vos){_NEAR}"
        r"(?:compte(?![ -]rendu)|mot de passe|identite|identifiants|messagerie|boite mail|adresse (?:e-?mail|mail|electronique))\b",
        rf"\b(?:connectez[- ]vous|vous connecter|identifiez[- ]vous){_NEAR}(?:compte(?![ -]rendu)|espace|messagerie)\b",
        rf"\bmot de passe (?:expire|expirera|a expire|arrive a expiration|va{_ADVERB} expirer)\b",
    ),
    "urgency": (
        r"\b(?:urgent|urgently|immediately|as soon as possible|asap|urgente|urgemment|d'urgence|immediatement|"
        r"des que possible)\b",
        r"\bwithin (?:the next )?(?:24|48) ?(?:hours?|hrs?|h)\b",
        r"\b(?:dans les|sous|dans un delai de) (?:24|48) ?(?:heures?|h)\b",
        rf"\baccount{_NEAR}will{_ADVERB} be{_ADVERB} (?:closed|suspended|locked|blocked|disabled|terminated|deactivated|deleted)\b",
        rf"\byour account (?:has been|is){_ADVERB} (?:suspended|locked|blocked|disabled|deactivated)\b",
        rf"\bcompte(?![ -]rendu){_NEAR}(?:sera|va{_ADVERB} etre){_ADVERB} (?:ferme|suspendu|bloque|desactive|cloture|supprime)\b",
        rf"\bvotre compte (?:a ete|est){_ADVERB} (?:suspendu|bloque|desactive)\b",
    ),
}
_RX = {name: re.compile("|".join(patterns)) for name, patterns in _PATTERNS.items()}
# at every word start, so that a reference in front of an IBAN does not swallow it
_IBAN = re.compile(r"\b(?=([a-z]{2}[0-9]{2}(?: ?[a-z0-9]{4}){2,7}(?: ?[a-z0-9]{1,3})?\b))")


def _is_iban(candidate: str) -> bool:
    """The candidate, or its first groups (the words after an IBAN look like groups), passes the IBAN checksum."""
    groups = candidate.split()
    for n in range(len(groups), 0, -1):
        number = "".join(groups[:n])
        if 15 <= len(number) <= 34 and int("".join(str(int(c, 36)) for c in number[4:] + number[:4])) % 97 == 1:
            return True
    return False


def _fold(text: str) -> str:
    """NFKC look-alikes made plain, then no accents, no invisible characters, one case and one space between words."""
    decomposed = unicodedata.normalize("NFKD", strip_invisible(unicodedata.normalize("NFKC", text))[0])
    plain = "".join(c for c in decomposed if unicodedata.category(c) not in ("Mn", "Cf"))
    plain = re.sub(r"(?<=[0-9]),(?=[0-9])", "", plain)  # 10,000 is one word
    return " ".join(plain.casefold().replace("’", "'").replace("ʼ", "'").split())


def categories(text: str) -> set[str]:
    """Which of "payment", "credentials" and "urgency" the text asks for or speaks of."""
    clean = _fold(text or "")
    found = {name for name, rx in _RX.items() if rx.search(clean)}
    if any(_is_iban(m.group(1)) for m in _IBAN.finditer(clean)):
        found.add("payment")
    return found
