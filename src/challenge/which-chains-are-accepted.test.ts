import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import { createAcceptedChainsGame, drawVisits, readVisit, runVisits, type Visit } from './which-chains-are-accepted';

/** Visits with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = (fixture.cases as unknown as { why: string; info: { visits: Visit[] }; accepted: boolean[] }[]).map((one) => ({ why: one.why, visits: one.info.visits, accepted: one.accepted }));

/** A student's program, written again here from the rules of the game. */
const judge = (visits: readonly Visit[], asksAboutBoth = true): boolean[] =>
  visits.map(({ policy, leaf_ocsp, intermediate_ocsp }) => {
    let allGood = true;
    for (const [answer, issuer] of [[leaf_ocsp, 'intermediate'], [asksAboutBoth ? intermediate_ocsp : leaf_ocsp, asksAboutBoth ? 'root' : 'intermediate']] as const) {
      if (answer === null) allGood = false;
      else if (answer.signed_with !== issuer) return false;
      else if (answer.this_update > 0 || answer.next_update < 0) allGood = false;
      else if (answer.status === 'revoked') return false;
      else if (answer.status !== 'good') allGood = false;
    }
    return allGood || policy === 'fail_open';
  });

describe('Which chains are accepted Challenge', () => {
  it('reproduces every visit that was worked out by hand, with real certificates', async () => {
    expect(byHand).toHaveLength(5);
    for (const { why, visits, accepted } of byHand) {
      expect(accepted, why).toHaveLength(visits.length);
      expect((await runVisits(visits)).map((one) => one.answer), why).toEqual(accepted);
      expect(visits.map((one) => readVisit(one).right), why).toEqual(accepted);
    }
  });

  it('gives the program the visits and nothing about the outcome', async () => {
    const { visits } = byHand[3]!;
    expect(await createAcceptedChainsGame(visits).oracles.info!(null)).toEqual({ visits });
  });

  it('is won in fresh games by asking about both certificates, and never by asking about the leaf only', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const visits = drawVisits();
      const game = createAcceptedChainsGame(visits);
      const info = await game.oracles.info!(null) as unknown as { visits: Visit[] };
      expect(await game.finish(game.parseResult(judge(info.visits)))).toMatchObject({ won: true, title: 'All 6 predictions are right' });
      const careless = createAcceptedChainsGame(visits);
      const lost = await careless.finish(careless.parseResult(judge(info.visits, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the chain is accepted\. The evidence was \w+ for the leaf and \w+ for the intermediate\./);
    }
  });

  it('draws all 50 lists of answers, and all eight careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const readings = drawVisits().map(readVisit);
      const right = readings.map((one) => one.right);
      const accepted = right.filter(Boolean).length;
      expect(accepted >= 2 && accepted <= 4).toBe(true);
      expect(Object.keys(readings[0]!.careless)).toHaveLength(8);
      for (const reader of Object.keys(readings[0]!.careless)) expect(readings.map((one) => one.careless[reader]), reader).not.toEqual(right);
      lists.add(right.join());
    }
    // Each list is missing after 1,500 draws with a chance of about 1 in 14 million million.
    expect(lists.size).toBe(50);
  }, 30_000);

  it('says what the evidence was and which rule decided', async () => {
    const whys = (await runVisits(byHand[3]!.visits)).map((one) => one.why);
    expect(whys[0]).toBe('The evidence was good for the leaf and unauthorized for the intermediate. The answer about the intermediate was signed with the intermediate key, not with the root key, and that rejects the chain under both policies.');
    expect(whys[4]).toBe('The evidence was unknown for the leaf and missing for the intermediate. Nothing rejects the chain, so the fail-open policy accepts.');
    expect(whys[5]).toBe('The evidence was good for the leaf and good for the intermediate. The strict policy accepts because both are good. The chain made with the stolen root key has valid signatures.');
  });
});
