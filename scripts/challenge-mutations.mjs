/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-chains-are-accepted.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every visit that was worked out by hand, with real certificates";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "the intermediate's response is never sent", owner: byHand,
    before: "for (const name of ['leaf', 'intermediate'] as const) {\n    const response",
    after: "for (const name of ['leaf', 'leaf'] as const) {\n    const response" },
  { name: "every client is strict", owner: byHand,
    before: "one.policy === 'strict' ? 'require-current-good' : 'allow-unknown'",
    after: "one.policy !== 'strict' ? 'require-current-good' : 'require-current-good'" },
  { name: "every response is signed with the right key", owner: byHand,
    before: "chain[response.signed_with].keyPair.privateKey",
    after: "chain[ISSUER[name]].keyPair.privateKey" },
];
