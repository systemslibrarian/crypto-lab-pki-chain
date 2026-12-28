def predict(scenario) -> list[bool]:
    info = scenario.info()

    answers = []
    for visit in info["visits"]:
        print(visit["visit"], "policy:", visit["policy"], "- stolen key:", visit["stolen_key"])
        print("   leaf:        ", visit["leaf_ocsp"])
        print("   intermediate:", visit["intermediate_ocsp"])
        # TODO: decide whether the validator accepts this chain.
        # What does each response prove, and what does the policy ask for?
        answers.append(False)

    # One answer for each visit, in this order: True if the chain is accepted.
    # For now this says that every chain is rejected.
    return answers
