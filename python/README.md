# PKI Chain Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-pki-chain/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_chains_are_accepted.py` and read it. It prints the six visits.
2. Run it. It says that every chain is rejected, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_chains_are_accepted.py
   ```

3. Decide for each visit whether the validator accepts the chain.

On Windows, type `py` instead of `python3`.

## The exercise

Six clients visit a site. Each client receives a chain: a leaf certificate, signed by the intermediate CA,
whose certificate is signed by the trusted root CA. In some visits an attacker has stolen the private key
of a CA and made the chain with it. The client also receives up to two signed OCSP responses, one about
the leaf and one about the intermediate. Which chains does the validator accept?

`scenario.info()` returns a dictionary with one entry, `visits`. It is a list of six dictionaries:

| Name | Value |
| --- | --- |
| `visit` | the name of the visit, `V1` to `V6` |
| `policy` | `fail_open` or `strict` |
| `stolen_key` | `none`, `intermediate` or `root`: the CA key that the attacker stole and used to make this chain |
| `leaf_ocsp` | the response about the leaf certificate, or `None` when there is none |
| `intermediate_ocsp` | the response about the intermediate certificate, or `None` when there is none |

Each response is a dictionary:

| Name | Value |
| --- | --- |
| `status` | `good`, `revoked` or `unknown` |
| `signed_with` | the private key that signed the response: `root`, `intermediate` or `leaf` |
| `this_update`, `next_update` | the first and the last hour for which the response is meant, counted from the moment of the check. `-24` is a day ago and `48` is in two days. |

The rules are the rules of the page:

- A response must be signed by the direct issuer of the certificate. A response with a wrong signature
  rejects the chain under both policies.
- A response from the right issuer that is not current is stale. It counts as a gap in the evidence,
  whatever its status says.
- A current `revoked` rejects the chain under both policies.
- `fail_open` accepts everything else. `strict` accepts only when both certificates have a current `good`.

`predict(scenario)` must return a list of six answers, in the same order as `visits`: `True` if the
validator accepts the chain, `False` if not.

You win a game when all six answers are right. At least two chains are accepted and at least two are
not. Guessing wins about 1 game in 50. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The private keys stay in the other process, and the chains are built and checked only after your answer
is in. Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run, and the stopped game is not a win and not a loss.

## One difference from the page

The page signs with ECDSA P-256. Python has no signatures of its own, so this kit has a small Schnorr
signature in a 768-bit group. A signature still verifies only under the key that made it and only for the
text that was signed, so the right answers are the same. The group is far too small for real use.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the signatures and the validator.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to check real certificates. Real
systems should use a maintained and reviewed TLS library.
