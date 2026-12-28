def evidence(response, issuer):
    """What one OCSP response really proves about a certificate that this issuer signed."""
    if response is None:
        return "missing"
    if response["signed_with"] != issuer:
        return "unauthorized"  # not the issuer's signature, so the answer proves nothing
    if not response["this_update"] <= 0 <= response["next_update"]:
        return "stale"         # a real answer, but not about this moment
    return response["status"]


def predict(scenario) -> list[bool]:
    answers = []
    for visit in scenario.info()["visits"]:
        # The intermediate signs for the leaf, and the root signs for the intermediate.
        found = [evidence(visit["leaf_ocsp"], "intermediate"), evidence(visit["intermediate_ocsp"], "root")]
        if "revoked" in found or "unauthorized" in found:
            accepted = False   # both policies stop here
        elif visit["policy"] == "fail_open":
            accepted = True    # a gap in the evidence is tolerated
        else:
            accepted = found == ["good", "good"]
        # The stolen key is not used: a thief's signature verifies like any other.
        answers.append(accepted)
    return answers
