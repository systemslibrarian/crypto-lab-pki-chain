import starter from '../python/starters/which_chains_are_accepted.py?raw';
import solution from '../python/solutions/which_chains_are_accepted.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createAcceptedChainsGame } from './challenge/which-chains-are-accepted';

export function mountPkiChainChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'pki-chain',
    level: 'Advanced',
    goal: 'Predict which certificate chains a validator accepts when a CA key may be stolen and the revocation evidence may be missing, old or signed by the wrong key.',
    intro:
      'In Exhibit 2 you can change the OCSP evidence and the revocation policy for one chain. In Exhibit 4 you can mark a CA as compromised. Now both happen together in six visits, and you write the rule that says which chains are accepted. Then the lab builds the chains, signs every response, and runs the same validator as Exhibit 2.',
    rules:
      'Every game has 6 new visits. At least 2 chains are accepted and at least 2 are not. There are 50 possible lists of answers and all are equally likely, so guessing wins about 1 game in 50. You win a game when all 6 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-chains-are-accepted',
      label: 'Find the accepted chains',
      description:
        'Six clients visit a site and receive a certificate chain. In some visits an attacker stole a CA key and made the chain with it. Each client also gets up to two signed OCSP responses, one about the leaf certificate and one about the intermediate certificate. Your program must decide for each visit whether the validator accepts the chain.',
      inputHint:
        'Return a list of 6 answers, in the order of the visits: True if the chain is accepted, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "visits", a list of 6 dictionaries. Each has "visit", its name, "policy", which is "fail_open" or "strict", "stolen_key", which is "none", "intermediate" or "root", and "leaf_ocsp" and "intermediate_ocsp". A response is None when there is none. Otherwise it is a dictionary with "status" ("good", "revoked" or "unknown"), "signed_with" ("root", "intermediate" or "leaf"), and "this_update" and "next_update", the first and the last hour for which the response is meant. Hours are counted from the moment of the check, so -24 is a day ago.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about the validator of this lab. It has no delegated OCSP responders and no other X.509 checks, and it does not say what a real browser would accept.',
      card: {
        construction:
          'The root CA signs the intermediate certificate, and the intermediate CA signs the leaf certificate. The client trusts the root. If "stolen_key" names a CA, the attacker made this chain with the private key of that CA. An OCSP response is a signed statement about one certificate. Here only the CA that issued the certificate may sign it.',
        game: 'The validator checks the chain, then the evidence, then the policy. The fail-open policy accepts a gap in the evidence. The strict policy needs a current good answer for both certificates. "signed_with" names the key that signed the response. It does not say whether the CA or a thief used that key.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that an attacker holds the stolen key of the intermediate CA. Before you run anything, decide which of the two responses the attacker can sign so that the validator believes it.',
        notes: [
          'The client is not told that a key was stolen. It sees only certificates and responses.',
          'A response that is signed by the wrong key is not treated like a missing response. Find the line in Exhibit 2 that says what happens.',
          'A response counts as stale when its time has not come yet, as well as when it is over.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC6960', label: 'RFC 6960: Online Certificate Status Protocol' },
          { href: 'https://doi.org/10.1109/sp.2017.17', label: 'CRLite: why browsers failed open, and how revocations can reach every client' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'First weigh the evidence, then apply the policy.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first asks what each response proves. A response from the wrong key is unauthorized. A response from the right key at the wrong time is stale. Only then does its status count. After that, one revoked or unauthorized answer rejects the chain under both policies. Fail open accepts everything else, and strict accepts only two good answers. The stolen key does not appear in the program at all. A signature made by a thief verifies like a signature made by the CA, so the validator cannot see the theft. The CA above has to say "revoked", and the client has to receive that answer while it is current. Under fail open, an attacker can win simply by keeping the answer away.',
      createGame: () => createAcceptedChainsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 6 answers, for example <code>return [True, False, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. For one game, write next to each response what it proves: good, revoked, unknown, stale, unauthorized or missing.',
        'Write down your six answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it asks about the leaf only. Find a visit that it gets wrong and say what the intermediate response said.',
        'A thief has the key of the intermediate CA, and the root CA has revoked that certificate. Say what the thief must do so that a fail-open client still accepts, and why this does not work with a strict client.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
