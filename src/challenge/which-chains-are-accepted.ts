/**
 * Challenge game: which certificate chains does the validator accept?
 *
 * Six clients each receive a chain and up to two signed OCSP responses. A CA key may be stolen, and
 * a response may be missing, old, or signed with the wrong key. The student predicts each verdict.
 * Then the lab makes real certificates and signatures and calls its own validateChain.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import {
  createCertificate,
  createDemoChain,
  createSignedOcspResponse,
  createTrustStore,
  validateChain,
  type Certificate,
  type CertificateChain,
  type OcspStatus,
  type TrustStore,
} from '../pki';
import { createScenarioGame, drawAnswers, pick, randomBelow, yesOrNo, type Outcome } from './scenario-game';

const NAMES = ['V1', 'V2', 'V3', 'V4', 'V5', 'V6'] as const;
/** At least this many chains are accepted, and at least this many are not. */
const LEAST = 2;
const HOUR = 3_600_000;

type Key = 'root' | 'intermediate' | 'leaf';
/** The two times are hours from the moment of the check. */
export type Response = { status: OcspStatus; signed_with: Key; this_update: number; next_update: number };
export type Visit = {
  visit: string;
  policy: 'fail_open' | 'strict';
  stolen_key: 'none' | 'intermediate' | 'root';
  leaf_ocsp: Response | null;
  intermediate_ocsp: Response | null;
};
/** Who signed this certificate, and so its status. */
const ISSUER = { leaf: 'intermediate', intermediate: 'root' } as const;

export const rules = yesOrNo({
  exercise: 'which-chains-are-accepted',
  noun: 'visit',
  shape: 'True if the validator accepts the chain, False if not.',
  yes: 'that the chain is accepted',
  no: 'that the chain is rejected',
});

/* ---------- The answers on paper ---------- */

type Evidence = OcspStatus | 'stale' | 'unauthorized' | 'missing';

/** What one OCSP response proves. The last two arguments make the careless versions. */
function evidence(response: Response | null, issuer: Key, checkSigner = true, checkTime = true): Evidence {
  if (!response) return 'missing';
  if (checkSigner && response.signed_with !== issuer) return 'unauthorized';
  if (checkTime && (response.this_update > 0 || response.next_update < 0)) return 'stale';
  return response.status;
}
function decide(policy: Visit['policy'], found: readonly Evidence[]): boolean {
  if (found.includes('revoked') || found.includes('unauthorized')) return false;
  return policy === 'fail_open' || found.every((one) => one === 'good');
}

export interface Reading { readonly right: boolean; readonly careless: Readonly<Record<string, boolean>> }
export function readVisit({ policy, stolen_key, leaf_ocsp, intermediate_ocsp }: Visit): Reading {
  const read = (checkSigner?: boolean, checkTime?: boolean) =>
    [evidence(leaf_ocsp, ISSUER.leaf, checkSigner, checkTime), evidence(intermediate_ocsp, ISSUER.intermediate, checkSigner, checkTime)];
  const found = read();
  const right = decide(policy, found);
  return {
    right,
    careless: {
      looksOnlyAtTheLeaf: decide(policy, found.slice(0, 1)),
      rejectsAfterATheft: right && stolen_key === 'none',
      doesNotCheckTheSigner: decide(policy, read(false)),
      doesNotCheckTheTime: decide(policy, read(true, false)),
      everyClientIsStrict: decide('strict', found),
      everyClientFailsOpen: decide('fail_open', found),
      aWrongSignerIsOnlyAGap: decide(policy, found.map((one) => (one === 'unauthorized' ? 'missing' : one))),
      looksOnlyAtThePolicy: policy === 'fail_open',
    },
  };
}

/* ---------- Drawing a scenario ---------- */

function drawResponse(issuer: Key): Response | null {
  if (randomBelow(7) === 0) return null;
  const others = (['root', 'intermediate', 'leaf'] as const).filter((key) => key !== issuer);
  let [this_update, next_update] = [-(1 + randomBelow(72)), 1 + randomBelow(72)];
  // Not current: already over, or not yet begun.
  if (randomBelow(4) === 0) [this_update, next_update] = randomBelow(4) > 0 ? [this_update - 73, this_update] : [next_update, next_update + 73];
  return {
    status: pick(['good', 'good', 'good', 'good', 'revoked', 'unknown'] as const),
    signed_with: randomBelow(5) === 0 ? pick(others) : issuer,
    this_update,
    next_update,
  };
}
const drawVisit = (visit: string): Visit => ({
  visit,
  policy: pick(['fail_open', 'strict'] as const),
  stolen_key: pick(['none', 'intermediate', 'root'] as const),
  leaf_ocsp: drawResponse(ISSUER.leaf),
  intermediate_ocsp: drawResponse(ISSUER.intermediate),
});

/** Draw the answers first, then visits that have them and that catch every careless reader. */
export function drawVisits(): Visit[] {
  const answers = drawAnswers(NAMES.length, LEAST);
  for (;;) {
    const visits = NAMES.map((name, place) => {
      let visit = drawVisit(name);
      while (readVisit(visit).right !== answers[place]) visit = drawVisit(name);
      return visit;
    });
    const readings = visits.map(readVisit);
    if (Object.keys(readings[0]!.careless).every((reader) => readings.some((one) => one.careless[reader] !== one.right))) return visits;
  }
}

/* ---------- Running one visit ---------- */

interface Site { readonly chain: CertificateChain; readonly trustStore: TrustStore }

/** The chain that the client receives. A thief builds its own part of it and signs with the stolen key. */
async function chainFor(stolen: Visit['stolen_key'], honest: CertificateChain): Promise<CertificateChain> {
  if (stolen === 'none') return honest;
  const issue = async (like: Certificate, issuerKey: CryptoKey) => {
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const cert = await createCertificate(like.subject, like.issuer, keyPair.publicKey, issuerKey, new Date(like.validFrom), new Date(like.validTo));
    return { cert, keyPair };
  };
  const intermediate = stolen === 'root' ? await issue(honest.intermediate.cert, honest.root.keyPair.privateKey) : honest.intermediate;
  return { root: honest.root, intermediate, leaf: await issue(honest.leaf.cert, intermediate.keyPair.privateKey) };
}

async function runVisit(one: Visit, site: Site): Promise<Outcome<boolean>> {
  const chain = await chainFor(one.stolen_key, site.chain);
  const now = Date.now();
  const signedOcspResponses = [];
  for (const name of ['leaf', 'intermediate'] as const) {
    const response = one[`${name}_ocsp`];
    if (!response) continue;
    const time = (hours: number) => new Date(now + hours * HOUR);
    signedOcspResponses.push(await createSignedOcspResponse(
      chain[name].cert, chain[response.signed_with].keyPair.privateKey, response.status, time(response.this_update), time(response.next_update)));
  }
  const result = await validateChain(chain, site.trustStore, [], [], {
    revocationPolicy: one.policy === 'strict' ? 'require-current-good' : 'allow-unknown',
    signedOcspResponses,
  });
  const about = ['OCSP revocation check', 'Revocation evidence policy'];
  const other = result.steps.find((step) => !step.ok && !about.includes(step.label));
  if (other) throw new Error(`The chain of this lab failed at a step that is not part of this game: ${other.label}.`);
  const [, leaf, intermediate] = /^Leaf=(\w+), intermediate=(\w+)\./.exec(result.steps.find((step) => step.label === about[0])!.details)!;
  return {
    answer: result.ok,
    why: explain(one, { leaf: leaf!, intermediate: intermediate! }, result.ok),
    evidence: { leaf_evidence: leaf!, intermediate_evidence: intermediate!, failed_steps: result.steps.filter((step) => !step.ok).map((step) => step.label) },
  };
}

function explain(one: Visit, found: Readonly<Record<'leaf' | 'intermediate', string>>, accepted: boolean): string {
  const facts = `The evidence was ${found.leaf} for the leaf and ${found.intermediate} for the intermediate.`;
  if (found.leaf === 'revoked' || found.intermediate === 'revoked') return `${facts} A current revoked answer from the right issuer rejects the chain under both policies.`;
  for (const name of ['leaf', 'intermediate'] as const) {
    if (found[name] !== 'unauthorized') continue;
    return `${facts} The answer about the ${name} was signed with the ${one[`${name}_ocsp`]!.signed_with} key, not with the ${ISSUER[name]} key, and that rejects the chain under both policies.`;
  }
  if (!accepted) return `${facts} The strict policy needs good for both, so it rejects.`;
  const thief = one.stolen_key === 'none' ? '' : ` The chain made with the stolen ${one.stolen_key} key has valid signatures.`;
  return `${facts} ${one.policy === 'strict' ? 'The strict policy accepts because both are good.' : 'Nothing rejects the chain, so the fail-open policy accepts.'}${thief}`;
}

/** One honest chain and one trust store for the whole game. */
export async function runVisits(visits: readonly Visit[]): Promise<Outcome<boolean>[]> {
  const chain = await createDemoChain();
  const site = { chain, trustStore: await createTrustStore(chain.root.cert) };
  const outcomes: Outcome<boolean>[] = [];
  for (const one of visits) outcomes.push(await runVisit(one, site));
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createAcceptedChainsGame(visits: readonly Visit[] = drawVisits()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { visits: structuredClone(visits) as Visit[] },
    names: visits.map((one) => `visit ${one.visit}`),
    run: () => runVisits(visits),
  });
}
