"""The PKI Chain game: six visits to a site, a certificate chain, and signed answers about revocation.

Your job is to predict which chains the validator accepts.

This file is a separate Python version of the game on the page. The page signs with ECDSA P-256. Python's
standard library has no signatures, so this kit has a small Schnorr signature. A signature still
verifies only under the key that made it, and only for the text that was signed.
"""

import hashlib
import json
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, yes_or_no

EXERCISES = ("which-chains-are-accepted",)
VISITS = ["V1", "V2", "V3", "V4", "V5", "V6"]
LEAST = 2  # at least this many chains are accepted, and at least this many are not
ISSUER = {"leaf": "intermediate", "intermediate": "root"}  # who signed this certificate, and so its status

RULES = yes_or_no("visit", "True if the validator accepts the chain, False if not.",
                  "that the chain is accepted", "that the chain is rejected")


# ---------- A small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _challenge(commitment, public, message):
    data = commitment.to_bytes(96, "big") + public.to_bytes(96, "big") + message
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    return commitment, (nonce + _challenge(commitment, pow(G, private, P), message) * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    return pow(G, answer, P) == commitment * pow(public, _challenge(commitment, public, message), P) % P


# ---------- The rule on paper ----------

def evidence(response, issuer, check_signer=True, check_time=True):
    """What one OCSP response proves: good, revoked, unknown, stale, unauthorized or missing."""
    if response is None:
        return "missing"
    if check_signer and response["signed_with"] != issuer:
        return "unauthorized"
    if check_time and not response["this_update"] <= 0 <= response["next_update"]:
        return "stale"
    return response["status"]


def decide(policy, found):
    if "revoked" in found or "unauthorized" in found:
        return False
    return policy == "fail_open" or all(one == "good" for one in found)


def read_visit(visit):
    """Decide one visit on paper: the right answer, and then eight careless ones."""
    policy, stolen = visit["policy"], visit["stolen_key"]
    both = [(visit["leaf_ocsp"], "intermediate"), (visit["intermediate_ocsp"], "root")]
    found = [evidence(*one) for one in both]
    right = decide(policy, found)
    return (right,
            decide(policy, found[:1]),                                             # looks at the leaf only
            right and stolen == "none",                                            # rejects because a key was stolen
            decide(policy, [evidence(*one, check_signer=False) for one in both]),  # does not check who signed
            decide(policy, [evidence(*one, check_time=False) for one in both]),    # does not check the time
            decide("strict", found),                                               # strict for everybody
            decide("fail_open", found),                                            # fail open for everybody
            decide(policy, ["missing" if one == "unauthorized" else one for one in found]),  # a wrong signer is only a gap
            policy == "fail_open")                                                 # looks at the policy only


# ---------- Drawing a scenario ----------

def _random_response(issuer):
    if secrets.randbelow(7) == 0:
        return None
    others = [key for key in ("root", "intermediate", "leaf") if key != issuer]
    start, end = -(1 + secrets.randbelow(72)), 1 + secrets.randbelow(72)
    if secrets.randbelow(4) == 0:  # not current: already over, or not yet begun
        start, end = (start - 73, start) if secrets.randbelow(4) else (end, end + 73)
    return {"status": secrets.choice(("good", "good", "good", "good", "revoked", "unknown")),
            "signed_with": secrets.choice(others) if secrets.randbelow(5) == 0 else issuer,
            "this_update": start, "next_update": end}


def _random_visit(name):
    return {"visit": name, "policy": secrets.choice(("fail_open", "strict")),
            "stolen_key": secrets.choice(("none", "intermediate", "root")),
            "leaf_ocsp": _random_response("intermediate"), "intermediate_ocsp": _random_response("root")}


def draw_scenario():
    """Draw the answers first, then visits that have them and that catch every careless answer."""
    answers = draw_answers(len(VISITS), LEAST)
    while True:
        visits = []
        for name, answer in zip(VISITS, answers):
            visit = _random_visit(name)
            while read_visit(visit)[0] != answer:
                visit = _random_visit(name)
            visits.append(visit)
        readings = [read_visit(visit) for visit in visits]
        if all(any(one[0] != one[rule] for one in readings) for rule in range(1, 9)):
            return {"visits": visits}


# ---------- Running it ----------

NAMES = {"root": "Root CA", "intermediate": "Intermediate CA", "leaf": "demo site"}


def _issue(subject, issuer, public, issuer_private):
    text = json.dumps([subject, issuer, public, secrets.token_hex(12)]).encode()
    return {"text": text, "signature": sign(issuer_private, text)}


def _signed_status(certificate, response, keys):
    text = json.dumps([hashlib.sha256(certificate["text"]).hexdigest(), response["status"],
                       response["this_update"], response["next_update"]]).encode()
    return {"text": text, "signature": sign(keys[response["signed_with"]][0], text)}


def _check_status(certificate, sent, issuer_public):
    if sent is None:
        return "missing"
    if not verify(issuer_public, sent["text"], sent["signature"]):
        return "unauthorized"
    about, status, start, end = json.loads(sent["text"])
    if about != hashlib.sha256(certificate["text"]).hexdigest():
        return "missing"
    return status if start <= 0 <= end else "stale"


def run_visit(visit):
    """Build the chain with real keys, let the holders of the keys sign, and validate."""
    root, intermediate, leaf = new_key(), new_key(), new_key()
    # Whoever holds the private key of the issuer can sign. A thief signs exactly like the CA.
    keys = {"root": root, "intermediate": intermediate, "leaf": leaf}
    trusted_root = root[1]
    chain = {"intermediate": _issue(NAMES["intermediate"], NAMES["root"], intermediate[1], root[0]),
             "leaf": _issue(NAMES["leaf"], NAMES["intermediate"], leaf[1], intermediate[0])}

    # The validator starts from the trusted root and takes the next key from the certificate itself.
    public, issuer_public = trusted_root, {}
    for name in ("intermediate", "leaf"):
        if not verify(public, chain[name]["text"], chain[name]["signature"]):
            raise RuntimeError("The chain of this lab does not verify. Run again.")
        issuer_public[name], public = public, json.loads(chain[name]["text"])[2]

    found = {}
    for name in ("leaf", "intermediate"):
        response = visit[f"{name}_ocsp"]
        sent = response and _signed_status(chain[name], response, keys)
        found[name] = _check_status(chain[name], sent, issuer_public[name])
    accepted = decide(visit["policy"], list(found.values()))
    return Outcome(accepted, _reason(visit, found, accepted))


def _reason(visit, found, accepted):
    facts = f"The evidence was {found['leaf']} for the leaf and {found['intermediate']} for the intermediate."
    thief = "" if visit["stolen_key"] == "none" else f" The chain made with the stolen {visit['stolen_key']} key has valid signatures."
    if "revoked" in found.values():
        return f"{facts} A current revoked answer from the right issuer rejects the chain under both policies."
    for name in ("leaf", "intermediate"):
        if found[name] == "unauthorized":
            signer = visit[f"{name}_ocsp"]["signed_with"]
            return (f"{facts} The answer about the {name} was signed with the {signer} key, not with the {ISSUER[name]} key, "
                    "and that rejects the chain under both policies.")
    if accepted and visit["policy"] == "strict":
        return f"{facts} The strict policy accepts because both are good.{thief}"
    if accepted:
        return f"{facts} Nothing rejects the chain, so the fail-open policy accepts.{thief}"
    return f"{facts} The strict policy needs good for both, so it rejects."


def run_lab(info):
    return [run_visit(visit) for visit in info["visits"]]


def create_game(exercise, info=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    info = info or draw_scenario()
    return Game(RULES, Round(info, [f"visit {visit['visit']}" for visit in info["visits"]], lambda: run_lab(info)))
