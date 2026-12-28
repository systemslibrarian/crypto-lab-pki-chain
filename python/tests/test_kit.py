"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["cases"]


class PkiChainTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-chains-are-accepted"
    SOLUTION = STARTER = "which_chains_are_accepted.py"
    # This program asks about the leaf only. The page asks about both certificates.
    CONTROL = ('evidence(visit["intermediate_ocsp"], "root")]', 'evidence(visit["leaf_ocsp"], "intermediate")]')
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_lab(one["info"])], one["accepted"])
                self.assertEqual([oracle.read_visit(visit)[0] for visit in one["info"]["visits"]], one["accepted"])
                game = oracle.create_game(self.EXERCISE, one["info"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["accepted"])

    def test_seven_more_careless_programs_never_win(self):
        for change in (("answers.append(accepted)", 'answers.append(accepted and visit["stolen_key"] == "none")'),
                       ('if response["signed_with"] != issuer:', "if False:"),
                       ('if not response["this_update"] <= 0 <= response["next_update"]:', "if False:"),
                       ('elif visit["policy"] == "fail_open":', "elif False:"),
                       ('elif visit["policy"] == "fail_open":', "elif True:"),
                       ('return "unauthorized"', 'return "missing"'),
                       ("answers.append(accepted)", 'answers.append(visit["policy"] == "fail_open")')):
            careless = self.program(*change)
            wins = sum(run_game.play(careless, self.EXERCISE).won for _ in range(8))
            self.assertEqual(wins, 0, change)

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(1500):
            visits = oracle.draw_scenario()["visits"]
            self.assertEqual([visit["visit"] for visit in visits], oracle.VISITS)
            for visit in visits:
                self.assertIn(visit["policy"], ("fail_open", "strict"))
                self.assertIn(visit["stolen_key"], ("none", "intermediate", "root"))
                for response in (visit["leaf_ocsp"], visit["intermediate_ocsp"]):
                    if response is not None:
                        self.assertIn(response["status"], ("good", "revoked", "unknown"))
                        self.assertIn(response["signed_with"], ("root", "intermediate", "leaf"))
                        self.assertLess(response["this_update"], response["next_update"])
                        self.assertNotIn(0, (response["this_update"], response["next_update"]))
            readings = [oracle.read_visit(visit) for visit in visits]
            for careless in range(1, 9):
                self.assertTrue(any(one[0] != one[careless] for one in readings))
            answers[tuple(one[0] for one in readings)] += 1
        # C(6,2) + C(6,3) + C(6,4) = 50 lists, 30 games each on average. 5.4 is one deviation.
        self.assertEqual(len(answers), 50)
        self.assertTrue(all(count < 70 for count in answers.values()))

    def test_a_signature_verifies_only_for_its_key_and_its_message(self):
        private, public = oracle.new_key()
        signature = oracle.sign(private, b"a message")
        self.assertTrue(oracle.verify(public, b"a message", signature))
        self.assertFalse(oracle.verify(public, b"another message", signature))
        self.assertFalse(oracle.verify(oracle.new_key()[1], b"a message", signature))
        self.assertFalse(oracle.verify(public, b"a message", (signature[0], signature[1] + 1)))


if __name__ == "__main__":
    unittest.main()
