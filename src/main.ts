import { siblingsView } from './siblings-view';
import './style.css';
import { curveStatusMarkup } from './curve-status';
import { placeCallout } from './challenge/panel';
import { mountPkiChainChallenge } from './student-challenge';
import {
  createCtLog,
  issueLogCertificate,
  nodeKey,
  reconstructInclusionRoot,
  type CtLog,
  type InclusionProof,
  type MerkleTreeNode,
  type SignedCertificateTimestamp,
  type ConsistencyProof,
  type MisissuanceResult,
} from './ct';
import {
  createDemoChain,
  createTrustStore,
  trustAnchorFingerprint,
  validateChain,
  createCrl,
  createOcspResponder,
  createSignedOcspResponse,
  compromisedSubtree,
  type Certificate,
  type CertificateChain,
  type SignedCertificate,
  type ValidationResult,
  type TrustStore,
  type CompromisedCa,
  type RevocationPolicy,
} from './pki';

type CertNode = 'root' | 'intermediate' | 'leaf';
type TrustContext = 'browser' | 'os' | 'application';
type PqMode = 'classical' | 'mldsa' | 'hybrid';
type OcspScenario = 'none' | 'current-good' | 'stale-good' | 'wrong-signer';

interface AppState {
  chain: CertificateChain;
  selectedNode: CertNode;
  /**
   * The one validation of record. Every surface that reports on signatures —
   * Exhibit 1's sign/verify badge, Exhibit 2's step list and verdict, Exhibit
   * 3's trust decision, Exhibit 4's signature column — reads this and only
   * this. A second, separately-computed "baseline" validation of the pristine
   * chain used to exist for Exhibit 4's benefit; it is what let two panels make
   * opposite claims about the same chain. Do not reintroduce one.
   */
  validation: ValidationResult | null;
  trustStores: Record<TrustContext, TrustStore>;
  trustContext: TrustContext;
  tamperedNodes: Set<CertNode>;
  revokeViaCrl: boolean;
  revokeViaOcsp: boolean;
  revocationPolicy: RevocationPolicy;
  ocspScenario: OcspScenario;
  compromisedCa: CompromisedCa | null;
  ctLog: CtLog;
  ctTree: MerkleTreeNode | null;
  proofTarget: number;
  latestSct: SignedCertificateTimestamp | null;
  latestProof: InclusionProof | null;
  latestProofRoot: string | null;
  latestConsistency: ConsistencyProof | null;
  latestConsistencyValid: boolean | null;
  misissuance: MisissuanceResult | null;
  pqMode: PqMode;
  rootFingerprint: string;
}

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) {
  throw new Error('Missing app root element.');
}

// Dismissal lasts for this page view, including interactive re-renders.
let curveStatusDismissed = false;

/** The exhibit strip under the hero: each exhibit's id and its own short title, in page order, and then the Challenge. */
const EXHIBITS: ReadonlyArray<readonly [string, string]> = [
  ['exhibit-1', 'The Chain'],
  ['exhibit-2', 'Chain Validation'],
  ['exhibit-3', 'Trust Stores'],
  ['exhibit-4', 'CA Compromise'],
  ['exhibit-5', 'Certificate Transparency'],
  ['exhibit-6', 'PQ Migration'],
  ['challenge', 'Challenge'],
];

/**
 * The strip is a jump menu: each link scrolls to its exhibit, whose
 * scroll-margin-top clears the sticky top bar. The link of the exhibit being
 * read carries aria-current="true", which the strip underlines in the accent.
 * Every render rebuilds the strip, so the links are looked up each time.
 */
function markExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  let current = 0;
  EXHIBITS.forEach(([id], i) => {
    const target = document.getElementById(id);
    if (target && target.getBoundingClientRect().top <= 120) current = i;
  });
  links.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
}
window.addEventListener('scroll', markExhibitStrip, { passive: true });
window.addEventListener('resize', markExhibitStrip);

const TAMPER_MARK = ' [tampered]';

function shortHex(value: string, count = 12): string {
  return value.length > count * 2 ? `${value.slice(0, count)}...${value.slice(-count)}` : value;
}

function shortSubject(value: string): string {
  return value.replace('CN=', '');
}

/** Apply a tamper to a certificate — flip a single signed field after issuance. */
function applyTamper(cert: Certificate): Certificate {
  return {
    ...cert,
    subject: `${cert.subject}${TAMPER_MARK}`,
  };
}

function tamperedSigned(signed: SignedCertificate, on: boolean): SignedCertificate {
  return on ? { ...signed, cert: applyTamper(signed.cert) } : signed;
}

/**
 * The chain as the validator sees it: pristine certificates with any toggled
 * tamper re-applied on top. The original `state.chain` is never mutated, so
 * tampering is fully reversible and learners can flip PASS↔FAIL at will.
 */
function effectiveChain(state: AppState): CertificateChain {
  return {
    root: tamperedSigned(state.chain.root, state.tamperedNodes.has('root')),
    intermediate: tamperedSigned(state.chain.intermediate, state.tamperedNodes.has('intermediate')),
    leaf: tamperedSigned(state.chain.leaf, state.tamperedNodes.has('leaf')),
  };
}

function certAt(state: AppState, node: CertNode): Certificate {
  const chain = effectiveChain(state);
  if (node === 'root') {
    return chain.root.cert;
  }
  if (node === 'intermediate') {
    return chain.intermediate.cert;
  }
  return chain.leaf.cert;
}

async function refreshCtTree(state: AppState): Promise<void> {
  state.ctTree = state.ctLog.size >= 1 ? await state.ctLog.treeLayout() : null;
}

async function recomputeValidation(state: AppState): Promise<void> {
  const chain = effectiveChain(state);

  const crls = state.revokeViaCrl
    ? [createCrl(chain.leaf.cert.issuer, [chain.leaf.cert.serialNumber])]
    : [];

  const ocsp = state.revokeViaOcsp
    ? [
        createOcspResponder(chain.leaf.cert.issuer, [
          { serialNumber: chain.leaf.cert.serialNumber, status: 'revoked' },
        ]),
      ]
    : [];

  const signedResponses = [];
  if (state.ocspScenario !== 'none') {
    const now = Date.now();
    const day = 24 * 60 * 60 * 1000;
    const from = new Date(now - 2 * day);
    const freshUntil = new Date(now + day);
    const leafUntil = state.ocspScenario === 'stale-good' ? new Date(now - day) : freshUntil;
    signedResponses.push(await createSignedOcspResponse(
      chain.leaf.cert,
      state.ocspScenario === 'wrong-signer' ? chain.leaf.keyPair.privateKey : chain.intermediate.keyPair.privateKey,
      'good', from, leafUntil,
    ));
    signedResponses.push(await createSignedOcspResponse(
      chain.intermediate.cert, chain.root.keyPair.privateKey, 'good', from, freshUntil,
    ));
  }

  state.validation = await validateChain(
    chain,
    state.trustStores[state.trustContext],
    crls,
    ocsp,
    { revocationPolicy: state.revocationPolicy, signedOcspResponses: signedResponses },
  );
}

interface PqProfile {
  mode: PqMode;
  label: string;
  alg: string;
  sigBytes: number;
  keyBytes: number;
  measured: boolean;
  note: string;
}

function pqProfiles(state: AppState): PqProfile[] {
  // Real, measured classical footprint from the live chain's leaf certificate.
  const classicalSig = state.chain.leaf.cert.signature.byteLength;
  const classicalKey = 65; // Uncompressed P-256 public point: 1 + 32 + 32 bytes.

  // Post-quantum sizes are NIST FIPS 204 ML-DSA-44 reference values.
  // This lab generates only the classical P-256 chain.
  const mldsaSig = 2420;
  const mldsaKey = 1312;

  return [
    {
      mode: 'classical',
      label: 'ECDSA P-256',
      alg: 'ECDSA P-256 / SHA-256',
      sigBytes: classicalSig,
      keyBytes: classicalKey,
      measured: true,
      note: 'Measured P-256 teaching example. WebCrypto support is separate from browser trust policy: Chrome plans to reject P-256 CA keys in chains to its Root Store from 15 March 2027. This lab’s synthetic validator does not implement that rule; see the Chrome policy panel.',
    },
    {
      mode: 'mldsa',
      label: 'ML-DSA-44',
      alg: 'ML-DSA-44 (FIPS 204, Dilithium family)',
      sigBytes: mldsaSig,
      keyBytes: mldsaKey,
      measured: false,
      note: 'Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time. ML-DSA aims to resist that threat. ~38× larger signatures inflate every handshake and certificate — the cost of post-quantum security.',
    },
    {
      mode: 'hybrid',
      label: 'P-256 + ML-DSA-44',
      alg: 'Hybrid dual signature (classical + PQ)',
      sigBytes: classicalSig + mldsaSig,
      keyBytes: classicalKey + mldsaKey,
      measured: false,
      note: 'Conceptual dual-signature footprint, not a generated hybrid certificate. Requiring BOTH signatures (AND), bound to the same message, identity and keys, can preserve authentication if one scheme is broken and the other remains secure. Accepting EITHER signature (OR) permits a forgery through the broken scheme.',
    },
  ];
}

function pqBarsMarkup(state: AppState): string {
  const profiles = pqProfiles(state);
  const maxSig = Math.max(...profiles.map((p) => p.sigBytes));

  return profiles
    .map((p) => {
      const width = Math.max(2, Math.round((p.sigBytes / maxSig) * 100));
      const active = state.pqMode === p.mode;
      return `
        <div class="pq-bar-row ${active ? 'active' : ''}">
          <span class="pq-bar-label">${p.label}${p.measured ? ' <span class="pq-tag">measured</span>' : ''}</span>
          <span class="pq-bar-track"><span class="pq-bar-fill" style="width: ${width}%"></span></span>
          <span class="pq-bar-value mono">${p.sigBytes.toLocaleString()} B</span>
        </div>`;
    })
    .join('');
}

const TAMPER_STEP_LABEL: Record<CertNode, string> = {
  root: 'Root self-signature',
  intermediate: 'Intermediate signature',
  leaf: 'Leaf signature',
};

const NODE_NAME: Record<CertNode, string> = {
  root: 'Root CA',
  intermediate: 'Intermediate CA',
  leaf: 'Leaf',
};

interface ScopeCard {
  heading: string;
  bullets: string[];
}

/**
 * Honest scope panel: what this lab models faithfully and what it leaves out.
 * Stated in the app, not buried in the README, because the header says "X.509 /
 * RFC 5280" and a learner is entitled to know exactly how far that claim goes.
 */
const SCOPE: ScopeCard[] = [
  {
    heading: 'What this models faithfully',
    bullets: [
      'Real ECDSA P-256 over SHA-256 signing and verification via <code>crypto.subtle</code> — no simulated signatures anywhere.',
      'The Root &rarr; Intermediate &rarr; Leaf issuance structure, including the root signing itself.',
      'Selected RFC 5280 validation concepts: issuer names, signatures and validity windows for the intermediate and leaf. A separately configured trust anchor is an input. This lab adds a date and self-signature check for its root fixture.',
      'Revocation as a <em>separate</em> check that can fail an otherwise perfectly-signed chain — the CRL and OCSP toggles both do this.',
      'CA compromise blast radius: a compromised issuer taints every certificate beneath it in the path.',
      'Certificate Transparency per RFC 6962 — real Merkle inclusion and consistency proofs over real SHA-256.',
    ],
  },
  {
    heading: 'What the JSON encoding leaves out',
    bullets: [
      'There is <strong>no ASN.1 and no DER in this lab</strong>. A certificate is a JavaScript object; the signed bytes are its <code>JSON.stringify</code> output with a fixed field order.',
      'So there are no <strong>parsing-differential bugs</strong> — and those are a real X.509 attack class. Historically, two parsers disagreeing about the same DER bytes has produced exploitable flaws: the null-byte-in-CN attacks, BER/DER length-encoding ambiguity, integer-overflow in length fields, and the OpenSSL name-constraints/punycode overflows. A JSON model cannot exhibit any of them, which means this lab cannot teach them.',
      'No DER-canonical fingerprints. The trust anchor is fingerprinted over the JSON payload, so it will not match the SHA-256 fingerprint your browser shows for any real certificate.',
      'No X.509 extensions: no <code>basicConstraints</code>/<code>pathLenConstraint</code>, no <code>keyUsage</code>/<code>extendedKeyUsage</code>, no DER <code>subjectAltName</code> or <code>nameConstraints</code>, no AIA. The sibling experiment instead signs JSON DNS-name and suffix-permission fields and enforces a DNS-only subset; the CA/leaf distinction remains positional.',
      'The original chain has no hostname verification. The sibling experiment checks an exact requested DNS name. Neither runs a wire protocol or TLS handshake — nothing here is transported.',
    ],
  },
  {
    heading: 'Where exactness is compressed for teaching',
    bullets: [
      'This lab shows a trust anchor and two path certificates. The root’s date and self-signature are extra lab checks. The sibling experiment provides two paths under one root. Real validators do <em>path building</em> — searching a pool of candidate issuers, possibly finding several valid paths or none.',
      'The CRL checkbox and revoked-status map are unsigned teaching inputs, not real CRL or OCSP protocol messages. The good/stale response toy signs JSON with the direct issuer key and checks signature and time window. There is no RFC 6960 ASN.1 encoding, delegated responder certificate, nonce, stapling, network retrieval, or real CRL signature/freshness validation. The fail-open versus strict choice is this lab’s explicit relying-party policy.',
      '&ldquo;Tamper&rdquo; appends a marker to a signed field after issuance. That is a deliberately obvious modification; the point being demonstrated is that <em>any</em> change to signed bytes breaks the signature, not that this particular change is realistic.',
      'ML-DSA signature and key sizes in Exhibit 6 are FIPS 204 reference figures. The classical P-256 bar is measured from this lab&rsquo;s live chain.',
    ],
  },
];

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Render Exhibit 2's cause→effect coupling for a tampered node: the byte-level
 * before/after of the signed payload's subject field, plus which validation
 * step flipped to FAIL as a result. Honest — the added bytes are the real
 * tamper mark the validator sees.
 */
function tamperCouplingMarkup(state: AppState): string {
  const tampered = (['root', 'intermediate', 'leaf'] as CertNode[]).filter((n) =>
    state.tamperedNodes.has(n),
  );
  if (tampered.length === 0) {
    return '';
  }

  const node = tampered.includes(state.selectedNode)
    ? state.selectedNode
    : tampered[tampered.length - 1];

  const pristine = state.chain[node].cert;
  const altered = applyTamper(pristine);

  // The subject field is the tampered one; everything else is byte-identical.
  const before = pristine.subject;
  const after = altered.subject;
  const addedBytes = new TextEncoder().encode(TAMPER_MARK).length;

  const stepLabel = TAMPER_STEP_LABEL[node];
  const brokeStep = state.validation?.steps.find((s) => s.label === stepLabel);
  const brokeFailed = brokeStep ? !brokeStep.ok : true;

  return `
    <div class="tamper-coupling" role="group" aria-label="Tamper cause and effect for ${NODE_NAME[node]}">
      <p class="tc-head"><strong>What the tamper did to ${NODE_NAME[node]}:</strong> ${addedBytes} bytes appended to the signed <code>subject</code> field.</p>
      <div class="tc-diff" role="region" aria-label="Signed payload before and after tamper" tabindex="0">
        <div class="tc-row">
          <span class="tc-label">signed</span>
          <span class="mono tc-bytes">&hellip;subject:"${escapeHtml(before)}"&hellip;</span>
        </div>
        <div class="tc-row">
          <span class="tc-label">now hashed</span>
          <span class="mono tc-bytes">&hellip;subject:"${escapeHtml(pristine.subject)}<span class="tc-added">${escapeHtml(TAMPER_MARK)}</span>"&hellip;</span>
        </div>
      </div>
      <p class="tc-effect ${brokeFailed ? 'fail' : 'pass'}" role="status">
        <span aria-hidden="true">${brokeFailed ? '✗' : '✓'}</span>
        Because those bytes differ from what was signed, the <a href="#step-${node}" class="tc-jump">${stepLabel}</a> check ${brokeFailed ? 'flipped to FAIL' : 'is currently PASS (repair applied)'} &mdash; the issuer&rsquo;s key never signed <em>${escapeHtml(after)}</em>.
      </p>
    </div>
  `;
}

/**
 * Exhibit 4 contrast panel: for each link, show the cryptographic signature
 * result next to what a client should distrust once it learns of the theft.
 * validateChain is not told about a compromise, so its verdict stays the same.
 * This is the whole "key stolen ≠ signature invalid" lesson made visible: with
 * no tamper applied, compromising a CA drops the trust column while every
 * signature keeps verifying.
 *
 * The signature column reads the LIVE validation, not the pristine baseline.
 * Reading the baseline meant that with a tamper ALSO applied this table printed
 * "signature verifies" — and the prose below it asserted "every signature still
 * verifies" — for the very link Exhibit 2 was simultaneously reporting as
 * failed. Two panels, one screen, opposite claims about the same chain.
 */
function compromiseLinksMarkup(state: AppState): string {
  const compromiseSet = compromisedSubtree(state.chain, state.compromisedCa);
  const steps = state.validation?.steps ?? [];
  const sigOk = (label: string): boolean => steps.find((s) => s.label === label)?.ok ?? true;

  const rows: Array<{ node: CertNode; sigLabel: string }> = [
    { node: 'root', sigLabel: 'Root self-signature' },
    { node: 'intermediate', sigLabel: 'Intermediate signature' },
    { node: 'leaf', sigLabel: 'Leaf signature' },
  ];

  const body = rows
    .map(({ node, sigLabel }) => {
      const cert = state.chain[node].cert;
      const verifies = sigOk(sigLabel);
      const distrusted = compromiseSet.has(cert.subject);
      return `
        <tr class="${distrusted ? 'row-distrusted' : ''}">
          <th scope="row">${NODE_NAME[node]}</th>
          <td class="${verifies ? 'pass' : 'fail'}"><span aria-hidden="true">${verifies ? '✓' : '✗'}</span> ${verifies ? 'signature verifies' : 'signature fails'}</td>
          <td class="${distrusted ? 'fail' : ''}"><span aria-hidden="true">${distrusted ? '✗' : '–'}</span> ${distrusted ? 'should be distrusted: CA compromised' : 'Outside the marked subtree'}</td>
        </tr>`;
    })
    .join('');

  const anyCompromise = state.compromisedCa !== null;
  const allSignaturesVerify = rows.every(({ sigLabel }) => sigOk(sigLabel));

  // Four honest readings, because tamper and compromise are independent toggles
  // and a learner can have both on at once.
  let contrast: string;
  if (anyCompromise && allSignaturesVerify) {
    contrast =
      'In this chain every <strong>signature still verifies</strong>. A client that learns of the theft should distrust the marked CA and its descendants. The validator in Exhibit 2 is not told about the theft, so its verdict does not change.';
  } else if (anyCompromise) {
    contrast =
      'Both failure modes are running at once. A row marked <strong>signature fails</strong> has an invalid signature. CA compromise also affects each link in the marked subtree, including any with a failed signature. The validator in Exhibit 2 is not told about the theft.';
  } else if (allSignaturesVerify) {
    contrast =
      'All three signatures verify. No CA is marked as compromised. Exhibit 3 shows the chain decision for the selected trust store.';
  } else {
    contrast =
      'No CA is marked as compromised. Each row marked <strong>signature fails</strong> identifies a certificate whose signed contents changed.';
  }

  return `
    <div class="compromise-table-wrap" tabindex="0" role="region" aria-label="Signature and trust comparison (scrollable)">
    <table class="compromise-table" aria-label="Signature validity and CA compromise by link">
      <thead>
        <tr>
          <th scope="col">Link</th>
          <th scope="col">Cryptographic signature</th>
          <th scope="col">Effect of CA compromise</th>
        </tr>
      </thead>
      <tbody>${body}</tbody>
    </table>
    </div>
    <p class="compromise-contrast ${anyCompromise ? 'is-compromise' : ''}">${contrast}</p>`;
}

/** Flatten a Merkle tree into rows keyed by level (leaves at level 0). */
function treeRows(root: MerkleTreeNode): MerkleTreeNode[][] {
  const rows: MerkleTreeNode[][] = [];
  const visit = (node: MerkleTreeNode): void => {
    (rows[node.level] ??= []).push(node);
    node.children.forEach(visit);
  };
  visit(root);
  // Sort each row left→right by the leaf span so the tree reads naturally.
  rows.forEach((row) => row.sort((a, b) => a.span[0] - b.span[0]));
  return rows;
}

/**
 * Given the target leaf index and the tree, return the node-keys of (a) the
 * ancestors of that leaf (the "recompute path" that is re-hashed up to the root)
 * and (b) the audit-path siblings (the ~log₂n hashes the proof actually carries).
 * Walking the real tree keeps the highlight identical to the RFC 6962 audit path.
 */
function proofHighlights(
  root: MerkleTreeNode,
  leafIndex: number,
): { ancestors: Set<string>; siblings: Set<string>; leafKey: string } {
  const ancestors = new Set<string>();
  const siblings = new Set<string>();
  let leafKey = '';
  let node: MerkleTreeNode | undefined = root;
  while (node) {
    if (node.isLeaf) {
      leafKey = nodeKey(node);
      break;
    }
    ancestors.add(nodeKey(node));
    const left: MerkleTreeNode = node.children[0];
    const right: MerkleTreeNode = node.children[1];
    if (leafIndex <= left.span[1]) {
      siblings.add(nodeKey(right));
      node = left;
    } else {
      siblings.add(nodeKey(left));
      node = right;
    }
  }
  // The root is an ancestor of the leaf but is drawn as the destination, not a
  // re-hash step; keep it in `ancestors` so it lights up as "recomputed root".
  return { ancestors, siblings, leafKey };
}

function merkleTreeMarkup(state: AppState): string {
  const tree = state.ctTree;
  if (!tree) {
    return `<p class="ct-empty">Submit at least one certificate to grow the Merkle log and draw its tree.</p>`;
  }

  const proof = state.latestProof;
  const hasProof = proof !== null && proof.treeSize === state.ctLog.size;
  const hl = hasProof
    ? proofHighlights(tree, proof.leafIndex)
    : { ancestors: new Set<string>(), siblings: new Set<string>(), leafKey: '' };
  const rootKey = nodeKey(tree);

  const rows = treeRows(tree);
  // Draw root row first (top) down to the leaf row (bottom).
  const rowsMarkup = rows
    .slice()
    .reverse()
    .map((row) => {
      const cells = row
        .map((node) => {
          const key = nodeKey(node);
          const isTarget = key === hl.leafKey;
          const isSibling = hl.siblings.has(key);
          const isAncestor = hl.ancestors.has(key) && key !== rootKey;
          const isRoot = key === rootKey;
          const dim = hasProof && !isTarget && !isSibling && !isAncestor && !isRoot;
          const classes = [
            'mtree-node',
            node.isLeaf ? 'leaf' : 'branch',
            isRoot ? 'is-root' : '',
            isTarget ? 'is-target' : '',
            isSibling ? 'is-sibling' : '',
            isAncestor ? 'is-ancestor' : '',
            dim ? 'is-dim' : '',
          ]
            .filter(Boolean)
            .join(' ');

          const roleLabel = isRoot
            ? 'Merkle root'
            : node.isLeaf
              ? `Leaf ${node.span[0]}`
              : `Node spanning leaves ${node.span[0]} to ${node.span[1]}`;
          const proofRole = isTarget
            ? ' (target leaf)'
            : isSibling
              ? ' (audit-path sibling)'
              : isAncestor
                ? ' (recomputed on path to root)'
                : '';

          // Leaf nodes are buttons so the learner can pick which leaf to prove.
          if (node.isLeaf) {
            return `<button type="button" class="${classes}" data-leaf-index="${node.span[0]}" aria-pressed="${isTarget}" aria-label="L${node.span[0]} ${shortHex(node.hash, 5)}: ${roleLabel}${proofRole}, hash ${shortHex(node.hash, 6)}">
              <span class="mtree-tag">L${node.span[0]}</span>
              <span class="mtree-hash mono">${shortHex(node.hash, 5)}</span>
            </button>`;
          }
          return `<div class="${classes}" role="group" aria-label="${roleLabel}${proofRole}, hash ${shortHex(node.hash, 6)}">
            <span class="mtree-tag">${isRoot ? 'root' : `[${node.span[0]}..${node.span[1]}]`}</span>
            <span class="mtree-hash mono">${shortHex(node.hash, 5)}</span>
          </div>`;
        })
        .join('');
      return `<div class="mtree-row">${cells}</div>`;
    })
    .join('');

  let legend = '';
  let rootCompare = '';
  if (hasProof && proof) {
    const match = state.latestProofRoot === tree.hash;
    legend = `
      <ul class="mtree-legend" aria-label="Merkle proof legend">
        <li><span class="swatch sw-target" aria-hidden="true"></span> Target leaf being proved</li>
        <li><span class="swatch sw-sibling" aria-hidden="true"></span> Audit-path sibling supplied by the log (${proof.auditPath.length} total)</li>
        <li><span class="swatch sw-ancestor" aria-hidden="true"></span> Recomputed while climbing to the root</li>
      </ul>`;
    rootCompare = `
      <div class="root-compare" role="group" aria-label="Root comparison">
        <div class="root-line">
          <span class="root-tag">Recomputed root</span>
          <span class="mono root-hash ${match ? 'pass' : 'fail'}">${shortHex(state.latestProofRoot ?? '', 10)}</span>
        </div>
        <div class="root-eq ${match ? 'pass' : 'fail'}" aria-hidden="true">${match ? '=' : '≠'}</div>
        <div class="root-line">
          <span class="root-tag">Log&rsquo;s stored root</span>
          <span class="mono root-hash ${match ? 'pass' : 'fail'}">${shortHex(tree.hash, 10)}</span>
        </div>
        <p class="root-verdict ${match ? 'pass' : 'fail'}">${
          match
            ? `verify = true — the ${proof.auditPath.length} sibling hash${proof.auditPath.length === 1 ? '' : 'es'} reconstruct exactly the log’s root, so leaf ${proof.leafIndex} is provably in the log.`
            : 'verify = false — the recomputed root does not match the log’s stored root.'
        }</p>
      </div>`;
  }

  return `
    <div class="mtree" role="group" aria-label="Merkle tree of ${state.ctLog.size} logged certificate${state.ctLog.size === 1 ? '' : 's'}${hasProof ? `, inclusion proof for leaf ${proof!.leafIndex}` : ''}">
      ${rowsMarkup}
    </div>
    ${legend}
    ${rootCompare}
    <p class="ct-hint">${
      hasProof
        ? 'Only the highlighted siblings travel with the proof — the dimmed nodes are not needed to rebuild the root, which is why the proof is O(log n), not the whole log.'
        : 'Click any leaf box (or &ldquo;Inclusion Proof&rdquo;) to prove it is in the log; the tree will light up exactly the sibling hashes needed to rebuild the root.'
    }</p>
  `;
}

/**
 * Exhibit 1 sign/verify flow: shows the issuer's PRIVATE key signing the
 * selected cert's fields, and the issuer's PUBLIC key verifying that signature.
 * For the self-signed root, issuer == subject. Keyed on the selected node so a
 * re-render restarts the CSS animation each time a chip is picked.
 */
function signVerifyMarkup(state: AppState): string {
  const node = state.selectedNode;
  const cert = certAt(state, node);
  const issuerName = node === 'root'
    ? `${shortSubject(cert.issuer)} (self)`
    : shortSubject(cert.issuer);
  const subjectName = shortSubject(cert.subject);
  const tampered = state.tamperedNodes.has(node);
  const verifies = !tampered;

  return `
    <div class="signflow" role="group" aria-label="Sign and verify flow for the ${NODE_NAME[node]} certificate" data-flow-node="${node}">
      <div class="sf-stage sf-sign">
        <span class="sf-key sf-priv" aria-hidden="true">🔑</span>
        <span class="sf-cap"><strong>${issuerName}</strong> private key</span>
        <span class="sf-verb">signs</span>
        <span class="sf-payload mono">subject:${subjectName} + public key</span>
      </div>
      <span class="sf-arrow" aria-hidden="true">&rarr;</span>
      <div class="sf-stage sf-sig">
        <span class="sf-sigblob mono" aria-hidden="true">⟨signature ${cert.signature.byteLength}B⟩</span>
      </div>
      <span class="sf-arrow" aria-hidden="true">&rarr;</span>
      <div class="sf-stage sf-verify">
        <span class="sf-key sf-pub" aria-hidden="true">🔓</span>
        <span class="sf-cap"><strong>${issuerName}</strong> public key</span>
        <span class="sf-verb">verifies</span>
        <span class="sf-result ${verifies ? 'pass' : 'fail'}"><span aria-hidden="true">${verifies ? '✓' : '✗'}</span> ${verifies ? 'valid' : 'invalid'}</span>
      </div>
    </div>
    <p class="sf-note">Signed with the issuer&rsquo;s <strong>private</strong> key; anyone verifies with the issuer&rsquo;s <strong>public</strong> key. That asymmetry is what lets a browser check a certificate it has never seen, using only the issuer it already trusts.</p>
  `;
}

/**
 * True when every scenario already holds the value `resetLab` would restore.
 * The Reset button is disabled only in that state.
 *
 * This used to consider the tamper / revocation / compromise / trust-store
 * knobs alone, so a learner who had submitted certificates to the CT log,
 * switched the PQ comparison, or picked a different chain node was left with a
 * permanently disabled Reset — and no other way to empty the log — while the
 * README promised the button "restores every scenario to its defaults".
 */
function labIsPristine(state: AppState): boolean {
  return (
    !siblingDirty &&
    state.tamperedNodes.size === 0 &&
    !state.revokeViaCrl &&
    !state.revokeViaOcsp &&
    state.revocationPolicy === 'allow-unknown' &&
    state.ocspScenario === 'none' &&
    state.compromisedCa === null &&
    state.trustContext === 'browser' &&
    state.pqMode === 'classical' &&
    state.selectedNode === 'leaf' &&
    state.ctLog.size === 0 &&
    state.misissuance === null
  );
}

function exhibitsMarkup(state: AppState): string {
  const selected = certAt(state, state.selectedNode);
  const compromiseSet = compromisedSubtree(state.chain, state.compromisedCa);
  const chainTrusted = state.validation?.ok ?? false;
  const signatureBytes = selected.signature.byteLength;
  const activePq = pqProfiles(state).find((p) => p.mode === state.pqMode)!;

  // The overall verdict names the checks that broke. It is the only part of
  // Exhibit 2 inside an aria-live region, so "Overall: FAIL" on its own told a
  // screen-reader user strictly less than the highlighted step list told a
  // sighted one.
  const validationSteps = state.validation?.steps ?? [];
  const failedChecks = validationSteps.filter((step) => !step.ok);
  const inconclusive = validationSteps.filter((step) =>
    ['missing', 'unknown', 'stale', 'unauthorized'].includes(step.evidence));
  const evidenceNote = inconclusive.length
    ? `${inconclusive.length} revocation evidence gap${inconclusive.length === 1 ? '' : 's'} (${inconclusive.map((step) => step.evidence).join(', ')}).`
    : '';
  const overallText =
    validationSteps.length === 0
      ? 'Overall: not yet validated.'
      : failedChecks.length === 0
        ? inconclusive.length
          ? `Overall: ACCEPTED under ${state.revocationPolicy === 'allow-unknown' ? 'fail-open' : 'strict'} policy — ${validationSteps.length - inconclusive.length} checks passed; ${evidenceNote}`
          : `Overall: PASS — all ${validationSteps.length} checks passed.`
        : `Overall: FAIL — ${failedChecks.length} of ${validationSteps.length} checks failed: ${failedChecks
            .map((step) => step.label)
            .join(', ')}.${evidenceNote ? ` ${evidenceNote}` : ''}`;

  const tamperLabel = (node: CertNode, name: string): string =>
    state.tamperedNodes.has(node) ? `Repair ${name}` : `Tamper ${name}`;

  return `
    <header class="cl-hero">
      <div class="hero-actions">
        <button id="reset-lab" class="btn ghost" type="button" aria-label="Reset lab: all scenarios back to defaults"${labIsPristine(state) ? ' disabled' : ''}>Reset lab</button>
      </div>
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">PKI Chain</h1>
        <p class="cl-hero-sub">Certificate Chain Trust &middot; X.509 / RFC 5280 <em>semantics</em>, JSON standing in for DER &middot; CT (RFC 6962)</p>
        <p class="cl-hero-desc">Walk a Root &rarr; Intermediate &rarr; Leaf chain link-by-link, tampering, revoking, and compromising CAs while live <code>crypto.subtle</code> signatures, Merkle inclusion/consistency proofs, and PQ signature sizes recompute in the browser. The chain, the signatures, and the validation logic are real; the <em>encoding</em> is not &mdash; see <a href="#scope">Scope</a>.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Publicly trusted HTTPS depends on correct certificate issuance as well as strong cryptography. A stolen CA key or hijacked domain-validation path can put a valid certificate in an attacker&rsquo;s hands. <a href="#certificate-issuance">See the real-world example</a>, then explore validation, revocation, and Certificate Transparency below.</p>
      </aside>
    </header>

    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
${EXHIBITS.map(([id, title], i) => `        <li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${title}</a></li>`).join('\n')}
      </ol>
    </nav>

    ${curveStatusMarkup(curveStatusDismissed)}

    <section class="panel exhibit" id="chrome-ca-policy" aria-labelledby="chrome-ca-heading">
      <h2 id="chrome-ca-heading" tabindex="-1">Chrome policy: CA keys and leaf keys</h2>
      <p><strong>OFFICIAL ACTION:</strong> from <time datetime="2027-03-15">15 March 2027</time>, Chrome intends to reject a chain to a Chrome Root Store root if any CA key uses ECDSA P-256, including a root, intermediate, or cross-certificate. Affected sites will show a full-page certificate warning. Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded. <a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">Chrome announcement</a> · <a href="https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o">Root Program scope</a>.</p>
      <p><strong>Read this lab’s chain:</strong> its Root CA and Intermediate CA both use P-256. Either CA key would trip the rule in an equivalent chain to a Chrome Root Store root. Its P-256 Leaf key would not trip this CA-key rule by itself.</p>
      <p><strong>Replacement example:</strong> a P-384 root signs a P-384 intermediate, which signs the leaf. No CA in that example uses P-256. This illustrates the CA-key condition only; all other certificate requirements still apply. Chrome prefers replacement chains that meet CNSA 1.0. This lab continues to generate its original P-256 teaching chain.</p>
      <p><strong>Why CA keys matter:</strong> a forged signature from an unconstrained, still-trusted CA could authorize a certificate for any site, if the resulting chain meets the client’s other requirements. A leaf key represents one certificate holder. This difference explains the reach of a CA-key policy; it does not identify an undisclosed attack.</p>
      <p class="teach"><strong>Policy boundary:</strong> the Browser, OS and Application stores below are synthetic teaching configurations. An ACCEPTED result reports this lab’s selected checks, not Chrome’s certificate acceptance. This panel explains the announced policy; the validator does not enforce it. The announcement gives no specific finding behind the change.</p>
    </section>

    <section class="panel exhibit" id="certificate-issuance" aria-labelledby="issuance-heading">
      <h2 id="issuance-heading">Certificate issuance: where trust can fail</h2>
      <p>An X.509 TLS server certificate binds a hostname to a public key through a CA&rsquo;s digital signature. The client checks the hostname, certificate chain, validity, and applicable trust policy; the server also proves possession of the matching private key during the handshake. Authentication depends on the issuer having authorized the <em>right</em> party to use that hostname.</p>
      <p>An attacker who obtains an unauthorized certificate and controls its matching private key can impersonate the named site to clients that accept it, if the attacker can intercept or redirect their connections. <strong>The legitimate server&rsquo;s private key need not be stolen, and the certificate&rsquo;s signature can still verify.</strong></p>
      <article class="teach" aria-labelledby="registry-hijack-heading">
        <h3 id="registry-hijack-heading">In the news &mdash; <time datetime="2026-10-06">October 6, 2026</time></h3>
        <p>Google reported hijacks of the <code>.gh</code>, <code>.sl</code>, and <code>.as</code> registries: attackers changed authoritative DNS records and obtained unauthorized certificates for some Google and other organizations&rsquo; domains. Google said its systems were not compromised and it had no reason to believe the issuing CAs had acted improperly. This illustrates a failure of the domain-control evidence used for issuance.</p>
        <p>Read <a href="https://arstechnica.com/security/2026/10/hackers-obtain-counterfeit-tls-certificates-for-google-and-other-large-services/" target="_blank" rel="noopener noreferrer">Dan Goodin&rsquo;s Ars Technica report</a> and <a href="https://blog.google/security/chromes-response-to-recent-cctld-registry-hijacks/" target="_blank" rel="noopener noreferrer">Google&rsquo;s incident response</a>.</p>
      </article>
      <article class="teach" aria-labelledby="acme-account-heading">
        <h3 id="acme-account-heading">One domain, two ACME accounts</h3>
        <p>Ordinary <code>dns-01</code> uses <code>_acme-challenge.example.org</code> for both accounts. The <a href="https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-account-label-06#section-3.2">DNS account label draft (&sect;3.2)</a> gives each account a different DNS name with <code>dns-account-01</code>:</p>
        <ul>
          <li>Account 1: <code>_ujmmovf2vn55tgye.<wbr>_acme-challenge.<wbr>example.org</code></li>
          <li>Account 2: <code>_irn4jvgahsogihvs.<wbr>_acme-challenge.<wbr>example.org</code></li>
        </ul>
        <p>Each name can be delegated separately. This verifies DNS control before issuance; it does not change certificate path validation or defend against a compromised registrar or registry. The IESG approved draft-06 on <time datetime="2026-12-03">3 December 2026</time> for publication as a Proposed Standard. It was still in the RFC Editor queue on 17 December.</p>
      </article>
      <p><strong>Connect it to the lab:</strong> compare <a href="#exhibit-2">signature validation and revocation</a> with the separate <a href="#sibling-lab">stolen-CA-key impersonation experiment</a>. Then explore <a href="#exhibit-5">Certificate Transparency</a>: logging makes issuance visible for monitoring; it does not establish that issuance was authorized. Detection must lead to a response, such as revocation or client-side blocking. This case study supplies real-world context; the lab does not simulate the registry hijack or a TLS handshake.</p>
    </section>

    <section class="panel exhibit" id="exhibit-1" aria-labelledby="ex1-heading">
      <h2 id="ex1-heading">Exhibit 1 &mdash; The Chain</h2>
      <p class="caption">Root CA &rarr; Intermediate CA &rarr; Leaf certificate with trust propagation from anchor to endpoint.</p>
      <div class="chain-row ${chainTrusted ? 'trust-flow-on' : ''}" role="group" aria-label="Certificate chain">
        <button type="button" class="cert-chip ${state.selectedNode === 'root' ? 'active' : ''} ${compromiseSet.has(state.chain.root.cert.subject) ? 'compromised' : ''}" data-select="root" aria-pressed="${state.selectedNode === 'root'}" aria-label="Root CA certificate${compromiseSet.has(state.chain.root.cert.subject) ? ', compromised' : ''}">Root CA</button>
        <span class="arrow" aria-hidden="true">&rarr;</span>
        <button type="button" class="cert-chip ${state.selectedNode === 'intermediate' ? 'active' : ''} ${compromiseSet.has(state.chain.intermediate.cert.subject) ? 'compromised' : ''}" data-select="intermediate" aria-pressed="${state.selectedNode === 'intermediate'}" aria-label="Intermediate CA certificate${compromiseSet.has(state.chain.intermediate.cert.subject) ? ', compromised' : ''}">Intermediate</button>
        <span class="arrow" aria-hidden="true">&rarr;</span>
        <button type="button" class="cert-chip ${state.selectedNode === 'leaf' ? 'active' : ''} ${compromiseSet.has(state.chain.leaf.cert.subject) ? 'compromised' : ''}" data-select="leaf" aria-pressed="${state.selectedNode === 'leaf'}" aria-label="Leaf certificate${compromiseSet.has(state.chain.leaf.cert.subject) ? ', compromised' : ''}">Leaf</button>
      </div>
      <p class="incident-note"><strong>CA-key policy labels:</strong> Root CA — P-256 CA key; Intermediate — P-256 CA key; Leaf — P-256 end-entity key. The CA links are the relevant ones for <a href="#chrome-ca-policy">Chrome’s announced rule</a>; this synthetic chain is not a public Chrome Root Store chain.</p>
      <div class="cert-inspector" role="region" aria-label="Certificate details for ${state.selectedNode}" aria-live="polite">
        <dl class="cert-fields">
          <dt>Subject</dt><dd>${selected.subject}</dd>
          <dt>Issuer</dt><dd>${selected.issuer}</dd>
          <dt>Serial</dt><dd><span class="mono">${selected.serialNumber}</span></dd>
          <dt>Validity</dt><dd>${new Date(selected.validFrom).toLocaleDateString()} &ndash; ${new Date(selected.validTo).toLocaleDateString()}</dd>
          <dt>Public Key</dt><dd>${selected.publicKey.kty ?? 'unknown'} / ${(selected.publicKey.crv ?? selected.publicKey.alg ?? 'n/a')}</dd>
          <dt>Signature Size</dt><dd>${signatureBytes} bytes</dd>
        </dl>
      </div>
      ${signVerifyMarkup(state)}
      <p class="incident-note"><strong>Encoding note:</strong> these are not real X.509 certificates. A certificate here is a JavaScript object, and the bytes that get signed are its <code>JSON.stringify</code> serialization &mdash; there is no ASN.1 or DER anywhere in this lab. It exercises selected RFC 5280 concepts, not complete path validation. <a href="#scope">What that leaves out &rarr;</a></p>
      <p class="teach"><strong>How trust flows:</strong> each certificate carries the <em>subject</em>&rsquo;s public key, signed by its <em>issuer</em>&rsquo;s private key. The Root signs itself; it signs the Intermediate; the Intermediate signs the Leaf. A configured trust anchor supplies the starting name and key. Signature, validity, revocation and policy checks answer separate questions about the path.</p>
    </section>

    <section class="panel exhibit" id="exhibit-2" aria-labelledby="ex2-heading">
      <h2 id="ex2-heading">Exhibit 2 &mdash; Chain Validation</h2>
      <p class="caption">WebCrypto verifies signatures. The lab separately checks validity dates, the selected trust anchor and revocation evidence.</p>
      <div class="control-row" role="toolbar" aria-label="Validation controls">
        <button id="run-validation" class="btn" type="button">Run Validation</button>
        <button class="btn ghost ${state.tamperedNodes.has('root') ? 'tampered' : ''}" data-tamper="root" type="button" aria-pressed="${state.tamperedNodes.has('root')}">${tamperLabel('root', 'Root')}</button>
        <button class="btn ghost ${state.tamperedNodes.has('intermediate') ? 'tampered' : ''}" data-tamper="intermediate" type="button" aria-pressed="${state.tamperedNodes.has('intermediate')}">${tamperLabel('intermediate', 'Intermediate')}</button>
        <button class="btn ghost ${state.tamperedNodes.has('leaf') ? 'tampered' : ''}" data-tamper="leaf" type="button" aria-pressed="${state.tamperedNodes.has('leaf')}">${tamperLabel('leaf', 'Leaf')}</button>
      </div>
      <fieldset class="control-row revocation-fieldset">
        <legend class="sr-only">Revocation simulation</legend>
        <label><input id="toggle-crl" type="checkbox" ${state.revokeViaCrl ? 'checked' : ''} /> Simulate CRL revocation</label>
        <label><input id="toggle-ocsp" type="checkbox" ${state.revokeViaOcsp ? 'checked' : ''} /> Simulate OCSP revoked</label>
        <label>OCSP evidence
          <select id="ocsp-scenario">
            <option value="none"${state.ocspScenario === 'none' ? ' selected' : ''}>No response</option>
            <option value="current-good"${state.ocspScenario === 'current-good' ? ' selected' : ''}>Issuer-signed current good</option>
            <option value="stale-good"${state.ocspScenario === 'stale-good' ? ' selected' : ''}>Issuer-signed but stale good</option>
            <option value="wrong-signer"${state.ocspScenario === 'wrong-signer' ? ' selected' : ''}>Wrong signer</option>
          </select>
        </label>
        <label>Revocation policy
          <select id="revocation-policy">
            <option value="allow-unknown"${state.revocationPolicy === 'allow-unknown' ? ' selected' : ''}>Fail open (accept unknown)</option>
            <option value="require-current-good"${state.revocationPolicy === 'require-current-good' ? ' selected' : ''}>Require current good evidence</option>
          </select>
        </label>
      </fieldset>
      <p class="incident-note"><strong>Revocation evidence:</strong> a signature authenticates a response but does not keep it fresh. Compare current good with signed-but-stale, then change policy. An RFC 6960 <code>unknown</code> status is not <code>good</code>; missing evidence is a separate case. This toy uses directly issuer-signed JSON, not OCSP wire messages or a complete TLS revocation policy. Source: <a href="https://www.rfc-editor.org/rfc/rfc6960#section-2.2" target="_blank" rel="noopener noreferrer">RFC 6960 §§2.2, 2.4, 4.2.2.1–4.2.2.2 (June 2013)</a>.</p>
      <ul class="step-list" aria-label="Validation steps" role="list">
        ${(state.validation?.steps ?? [])
          .map((step) => {
            const stepNode = (['root', 'intermediate', 'leaf'] as CertNode[]).find(
              (n) => TAMPER_STEP_LABEL[n] === step.label,
            );
            const anchorId = stepNode ? ` id="step-${stepNode}"` : '';
            const flipped = stepNode && state.tamperedNodes.has(stepNode) && !step.ok ? ' flipped' : '';
            const displayState = step.evidence === 'passed' || step.evidence === 'good' ? 'pass'
              : step.evidence === 'failed' || step.evidence === 'revoked' || step.evidence === 'unauthorized' ? 'fail' : 'unknown';
            return `<li${anchorId} class="${displayState}${flipped}" data-accepted="${step.ok}" data-evidence="${step.evidence}" aria-label="${step.label}: ${step.evidence}${flipped ? ', broken by tamper' : ''}"><strong>${step.label}:</strong> ${step.details}</li>`;
          })
          .join('')}
      </ul>
      <p class="status ${state.validation?.ok ? inconclusive.length ? 'unknown' : 'pass' : 'fail'}" role="status" aria-live="polite">${overallText}</p>
      ${tamperCouplingMarkup(state)}
      <p class="teach"><strong>Try it:</strong> a signature covers the exact bytes of the fields it signs. <em>Tamper</em> any certificate &mdash; this flips one signed field <em>after</em> issuance &mdash; and that link&rsquo;s signature check fails immediately, because the issuer never signed the altered bytes. The panel above shows the exact bytes that changed and links to the specific check they broke. Click again to <em>repair</em> and watch it pass. This is why an attacker cannot edit a certificate without the issuer&rsquo;s private key.</p>
    </section>

    <section class="panel exhibit" id="exhibit-3" aria-labelledby="ex3-heading">
      <h2 id="ex3-heading">Exhibit 3 &mdash; Trust Stores</h2>
      <p class="caption">The same chain can be accepted or rejected depending on browser, OS, or app trust roots.</p>
      <div class="tab-row" role="tablist" aria-label="Trust store context">
        <button class="tab ${state.trustContext === 'browser' ? 'active' : ''}" data-context="browser" type="button" role="tab" aria-selected="${state.trustContext === 'browser'}">Browser Store</button>
        <button class="tab ${state.trustContext === 'os' ? 'active' : ''}" data-context="os" type="button" role="tab" aria-selected="${state.trustContext === 'os'}">OS Store</button>
        <button class="tab ${state.trustContext === 'application' ? 'active' : ''}" data-context="application" type="button" role="tab" aria-selected="${state.trustContext === 'application'}">Application Store</button>
      </div>
      <p>Current context: <strong>${state.trustContext}</strong></p>
      <p>Root fingerprint: <span class="mono">${shortHex(state.rootFingerprint, 18)}</span></p>
      <p>Context trust decision: <strong class="${state.validation?.ok ? 'pass' : 'fail'}">${state.validation?.ok ? 'Trusted' : 'Rejected'}</strong></p>
      <p class="teach"><strong>Why the OS store rejects this chain:</strong> the same cryptographically valid chain is <em>Trusted</em> by the Browser and Application stores but <em>Rejected</em> by the OS store &mdash; not because any signature is wrong, but because that store does not list this Root&rsquo;s fingerprint as an anchor. Trust is a policy decision about <em>which roots you choose to believe</em>, not a property of the math.</p>
      <div class="incident-grid">
        <article><h3>DigiNotar (2011)</h3><p>Fraudulent certs for major domains triggered emergency root distrust.</p></article>
        <article><h3>Symantec Distrust (2017)</h3><p>Chrome removed trust after systemic issuance and audit failures.</p></article>
        <article><h3>TrustCor Removal (2022)</h3><p>Mozilla removed root trust over ownership and compliance concerns.</p></article>
      </div>
    </section>

    <section class="panel exhibit" id="exhibit-4" aria-labelledby="ex4-heading">
      <h2 id="ex4-heading">Exhibit 4 &mdash; CA Compromise</h2>
      <p class="caption">Mark a CA as compromised and see which certificates in its issued subtree should be distrusted.</p>
      <div class="tab-row" role="tablist" aria-label="Compromise scenario">
        <button class="tab ${state.compromisedCa === null ? 'active' : ''}" data-compromise="none" type="button" role="tab" aria-selected="${state.compromisedCa === null}">No Compromise</button>
        <button class="tab ${state.compromisedCa === 'intermediate' ? 'active' : ''}" data-compromise="intermediate" type="button" role="tab" aria-selected="${state.compromisedCa === 'intermediate'}">Intermediate Compromised</button>
        <button class="tab ${state.compromisedCa === 'root' ? 'active' : ''}" data-compromise="root" type="button" role="tab" aria-selected="${state.compromisedCa === 'root'}">Root Compromised</button>
      </div>
      <p>Certificates in the marked subtree:</p>
      <ul class="subtree-list" aria-live="polite">
        ${compromiseSet.size === 0 ? '<li>None</li>' : Array.from(compromiseSet, subject =>
          `<li class="fail">${escapeHtml(shortSubject(subject))}</li>`).join('')}
      </ul>
      ${compromiseLinksMarkup(state)}
      <div id="sibling-mount"></div>
      <p class="teach"><strong>Blast radius:</strong> an unconstrained stolen CA private key can mint <em>new</em> valid certificates for names outside its existing subtree, so every certificate beneath the compromised CA must be treated as untrustworthy &mdash; even leaves that were issued correctly. Compromise the Intermediate and the Leaf falls; compromise the Root and the entire hierarchy falls. This is why Root keys live offline in HSMs and day-to-day issuance is delegated to Intermediates.</p>
      <p class="incident-note"><strong>DigiNotar 2011:</strong> attacker-issued fraudulent certificates (including google.com), prompting browser vendors to distrust the CA and break trust for all descendants.</p>
    </section>

    <section class="panel exhibit" id="exhibit-5" aria-labelledby="ex5-heading">
      <h2 id="ex5-heading">Exhibit 5 &mdash; Certificate Transparency</h2>
      <p class="caption">Submit a certificate signed by the demo intermediate CA, inspect its log receipt, and verify its inclusion. The monitor compares issuer names. A valid inclusion proof establishes only that the entry is in this log.</p>
      <div class="control-row">
        <button id="ct-submit" class="btn" type="button">Submit Certificate to CT Log</button>
        <button id="ct-proof" class="btn ghost" type="button" ${state.ctLog.size < 1 ? 'disabled' : ''}>Inclusion Proof</button>
        <button id="ct-consistency" class="btn ghost" type="button" ${state.ctLog.size < 2 ? 'disabled' : ''}>Consistency Proof</button>
        <button id="ct-misissue" class="btn danger" type="button">Simulate Misissuance</button>
      </div>
      <p>Log size: <strong>${state.ctLog.size}</strong> | Log ID: <span class="mono">${shortHex(state.ctLog.logId, 14)}</span></p>
      <p>SCT: ${state.latestSct ? `<span class="mono">${shortHex(state.latestSct.entryHash, 14)}</span> at ${new Date(state.latestSct.timestamp).toLocaleTimeString()}` : 'No SCT generated yet.'}</p>
      <div class="mtree-wrap" role="region" aria-label="Merkle tree inclusion-proof visualization" tabindex="0">
        ${merkleTreeMarkup(state)}
      </div>
      <p>Consistency proof: ${state.latestConsistency ? `old=${state.latestConsistency.oldSize} &rarr; new=${state.latestConsistency.newSize}, path=${state.latestConsistency.proof.length} hash${state.latestConsistency.proof.length === 1 ? '' : 'es'}, verify=<strong class="${state.latestConsistencyValid ? 'pass' : 'fail'}">${state.latestConsistencyValid ? 'true' : 'false'}</strong>` : 'Not generated.'}</p>
      <p class="status ${state.misissuance ? (state.misissuance.suspicious ? 'fail' : 'pass') : 'unknown'}" role="status" aria-live="polite">Misissuance monitor: ${state.misissuance ? state.misissuance.reason : 'No monitor check run.'}</p>
      <p class="teach"><strong>What the log evidence establishes:</strong> an SCT is the log’s signed promise to include the entry within its Maximum Merge Delay. This classroom log inserts the entry immediately. An inclusion proof shows that the entry is committed under a specific tree root. A consistency proof shows that a later tree extends an earlier one by appending entries. A single view cannot establish that every observer received the same history. Comparing authenticated tree heads can expose inconsistent views. Certificate validation and browser CT policy are separate: browsers have rules for acceptable SCTs, while an inclusion proof alone establishes membership under the checked root. See <a href="https://www.rfc-editor.org/rfc/rfc6962.html#section-3">RFC 6962 §3</a> and <a href="https://googlechrome.github.io/CertificateTransparency/ct_policy.html">Chrome’s CT policy</a>.</p>
    </section>

    <section class="panel exhibit" id="exhibit-6" aria-labelledby="ex6-heading">
      <h2 id="ex6-heading">Exhibit 6 &mdash; PQ Migration</h2>
      <p class="caption">Compare classical and post-quantum certificate signature footprints and migration strategy.</p>
      <div class="tab-row" role="tablist" aria-label="Post-quantum algorithm selection">
        <button class="tab ${state.pqMode === 'classical' ? 'active' : ''}" data-pq="classical" type="button" role="tab" aria-selected="${state.pqMode === 'classical'}">P-256</button>
        <button class="tab ${state.pqMode === 'mldsa' ? 'active' : ''}" data-pq="mldsa" type="button" role="tab" aria-selected="${state.pqMode === 'mldsa'}">ML-DSA</button>
        <button class="tab ${state.pqMode === 'hybrid' ? 'active' : ''}" data-pq="hybrid" type="button" role="tab" aria-selected="${state.pqMode === 'hybrid'}">Hybrid</button>
      </div>
      <p class="caption">Signature size (bytes), drawn to scale &mdash; the classical bar is measured from this lab&rsquo;s live chain:</p>
      <div class="pq-bars" role="group" aria-label="Signature size comparison">
        ${pqBarsMarkup(state)}
      </div>
      <h3>${activePq.label}</h3>
      <p><strong>Algorithm:</strong> ${activePq.alg}</p>
      <p><strong>Signature footprint:</strong> ${activePq.sigBytes.toLocaleString()} bytes${activePq.measured ? ' (measured live)' : ' (FIPS 204 reference)'}</p>
      <p><strong>Public key footprint:</strong> ${activePq.keyBytes.toLocaleString()} bytes</p>
      <p>${activePq.note}</p>
      <p class="incident-note"><strong>Verification policy matters:</strong> if an attacker forges the classical signature but cannot forge ML-DSA, AND rejects the forged object; OR accepts it. This is a conceptual case, not a live hybrid verifier. A mixed chain uses different algorithms at different levels: a PQ root alone does not protect classical lower links. <a href="https://eprint.iacr.org/2021/1447">Mixed-chain migration research</a>.</p>
      <p class="incident-note">This lab generates its P-256 signatures in WebCrypto and uses FIPS 204 reference values for ML-DSA. WebCrypto algorithm support depends on browser and version. Availability in the API is separate from browser TLS certificate acceptance.</p>
    </section>

    <section class="panel exhibit" id="scope" aria-labelledby="scope-heading">
      <h2 id="scope-heading">Scope &mdash; what this lab does and does not model</h2>
      <p class="caption">This demo models X.509 <em>semantics</em> &mdash; the chain, the signatures, the validation logic &mdash; with a JSON encoding standing in for DER. Everything cryptographic is real; the wire format is not.</p>
      <div class="incident-grid">
        ${SCOPE.map(
          (card) => `
          <article>
            <h3>${card.heading}</h3>
            <ul class="scope-list">${card.bullets.map((b) => `<li>${b}</li>`).join('')}</ul>
          </article>`,
        ).join('')}
      </div>
      <p class="teach"><strong>Why say this out loud:</strong> a demo that showed <code>JSON.stringify</code> output under a badge reading &ldquo;X.509 &middot; RFC 5280&rdquo; would teach a learner that they had seen a certificate. They have not &mdash; they have seen what a certificate <em>means</em>. Real X.509 is an ASN.1/DER structure, and a large share of the CVEs in this area live in the gap between the two: in how bytes are parsed, not in how signatures are checked. That gap is exactly what this lab omits.</p>
    </section>
  `;
}

async function resetLab(state: AppState): Promise<void> {
  state.tamperedNodes.clear();
  state.revokeViaCrl = false;
  state.revokeViaOcsp = false;
  state.revocationPolicy = 'allow-unknown';
  state.ocspScenario = 'none';
  state.compromisedCa = null;
  state.trustContext = 'browser';
  state.pqMode = 'classical';
  state.selectedNode = 'leaf';
  state.ctLog = await createCtLog();
  state.ctTree = null;
  state.proofTarget = -1;
  state.latestSct = null;
  state.latestProof = null;
  state.latestProofRoot = null;
  state.latestConsistency = null;
  state.latestConsistencyValid = null;
  state.misissuance = null;
  await recomputeValidation(state);
}

function bindEvents(state: AppState): void {
  document.querySelector<HTMLButtonElement>('#dismiss-curve-status')?.addEventListener('click', () => {
    curveStatusDismissed = true;
    const notice = document.querySelector<HTMLElement>('#curve-status-2026-12');
    if (notice) notice.hidden = true;
    document.querySelector<HTMLElement>('#chrome-ca-heading')?.focus({ preventScroll: true });
  });

  document.querySelector<HTMLButtonElement>('#reset-lab')?.addEventListener('click', async () => {
    siblingDirty = false;
    siblingView = undefined;
    await resetLab(state);
    render(state);
  });

  document.querySelectorAll<HTMLButtonElement>('[data-select]').forEach((button) => {
    button.addEventListener('click', () => {
      const selected = button.dataset.select as CertNode;
      const hadFocus = document.activeElement === button;
      state.selectedNode = selected;
      render(state);
      if (hadFocus) document.querySelector<HTMLButtonElement>(`[data-select="${selected}"]`)?.focus({ preventScroll: true });
    });
  });

  document.querySelector<HTMLButtonElement>('#run-validation')?.addEventListener('click', async (event) => {
    const button = event.currentTarget;
    await recomputeValidation(state);
    const hadFocus = document.activeElement === button;
    render(state);
    if (hadFocus) document.querySelector<HTMLButtonElement>('#run-validation')?.focus({ preventScroll: true });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-tamper]').forEach((button) => {
    button.addEventListener('click', async () => {
      const node = button.dataset.tamper as CertNode;
      if (state.tamperedNodes.has(node)) {
        state.tamperedNodes.delete(node);
      } else {
        state.tamperedNodes.add(node);
      }
      state.selectedNode = node;
      await recomputeValidation(state);
      render(state);
    });
  });

  async function updateRevocation(): Promise<void> {
    await recomputeValidation(state);
    const focused = document.querySelector<HTMLElement>('.revocation-fieldset :focus');
    render(state);
    if (focused?.id) document.getElementById(focused.id)?.focus({ preventScroll: true });
  }

  document.querySelector<HTMLInputElement>('#toggle-crl')?.addEventListener('change', async (event) => {
    const input = event.target as HTMLInputElement;
    state.revokeViaCrl = input.checked;
    await updateRevocation();
  });

  document.querySelector<HTMLInputElement>('#toggle-ocsp')?.addEventListener('change', async (event) => {
    const input = event.target as HTMLInputElement;
    state.revokeViaOcsp = input.checked;
    await updateRevocation();
  });

  document.querySelector<HTMLSelectElement>('#ocsp-scenario')?.addEventListener('change', async (event) => {
    state.ocspScenario = (event.target as HTMLSelectElement).value as OcspScenario;
    await updateRevocation();
  });

  document.querySelector<HTMLSelectElement>('#revocation-policy')?.addEventListener('change', async (event) => {
    const policy = event.currentTarget as HTMLSelectElement;
    state.revocationPolicy = policy.value as RevocationPolicy;
    await updateRevocation();
  });

  document.querySelectorAll<HTMLButtonElement>('[data-context]').forEach((button) => {
    button.addEventListener('click', async () => {
      state.trustContext = button.dataset.context as TrustContext;
      await recomputeValidation(state);
      render(state);
    });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-compromise]').forEach((button) => {
    button.addEventListener('click', () => {
      const mode = button.dataset.compromise;
      state.compromisedCa = mode === 'none' ? null : (mode as CompromisedCa);
      render(state);
    });
  });

  document.querySelector<HTMLButtonElement>('#ct-submit')?.addEventListener('click', async () => {
    const log = state.ctLog;
    const entry = await issueLogCertificate(state.chain);
    const sct = await log.submitCertificate(entry);
    if (state.ctLog !== log) return;
    state.latestSct = sct;
    state.latestProof = null;
    state.latestConsistency = null;
    state.proofTarget = state.ctLog.size - 1;
    await refreshCtTree(state);
    render(state);
  });

  async function showInclusionProof(target: number): Promise<void> {
    const log = state.ctLog;
    const size = log.size;
    state.proofTarget = target;
    const proof = await log.generateInclusionProof(target);
    const root = await reconstructInclusionRoot(proof);
    if (state.ctLog !== log || log.size !== size || state.proofTarget !== target) return;
    state.latestProof = proof;
    state.latestProofRoot = root;
    render(state);
  }

  document.querySelector<HTMLButtonElement>('#ct-proof')?.addEventListener('click', () => {
    const target = state.proofTarget >= 0 && state.proofTarget < state.ctLog.size
      ? state.proofTarget
      : state.ctLog.size - 1;
    if (target >= 0) void showInclusionProof(target);
  });

  document.querySelectorAll<HTMLButtonElement>('[data-leaf-index]').forEach((button) => {
    button.addEventListener('click', () => void showInclusionProof(Number(button.dataset.leafIndex)));
  });

  document.querySelector<HTMLButtonElement>('#ct-consistency')?.addEventListener('click', async () => {
    if (state.ctLog.size < 2) {
      return;
    }
    state.latestConsistency = await state.ctLog.generateConsistencyProof(state.ctLog.size - 1, state.ctLog.size);
    state.latestConsistencyValid = await state.ctLog.verifyConsistencyProof(state.latestConsistency);
    render(state);
  });

  document.querySelector<HTMLButtonElement>('#ct-misissue')?.addEventListener('click', async () => {
    const forged: Certificate = {
      ...state.chain.leaf.cert,
      issuer: 'CN=Compromised DigiNotar CA',
      serialNumber: `${state.chain.leaf.cert.serialNumber}ff`,
    };

    await state.ctLog.submitCertificate(forged);
    state.misissuance = state.ctLog.detectMisissuance(forged, new Set([state.chain.intermediate.cert.subject]));
    // A misissuance submission appends to the same log, so it invalidates the
    // outstanding proofs exactly as a normal submission does. Without this the
    // consistency readout kept reporting "old=2 → new=3, verify=true" against a
    // tree that had already grown to 4 — a verdict outliving its input.
    state.latestProof = null;
    state.latestProofRoot = null;
    state.latestConsistency = null;
    state.latestConsistencyValid = null;
    await refreshCtTree(state);
    render(state);
  });

  document.querySelectorAll<HTMLButtonElement>('[data-pq]').forEach((button) => {
    button.addEventListener('click', () => {
      state.pqMode = button.dataset.pq as PqMode;
      render(state);
    });
  });
}

let siblingView: HTMLElement | undefined;
let siblingDirty = false;

function render(state: AppState): void {
  app!.innerHTML = `<main class="page">${exhibitsMarkup(state)}</main>`;
  bindEvents(state);
  siblingView ??= siblingsView(() => {
    siblingDirty = true;
    const reset = document.querySelector<HTMLButtonElement>('#reset-lab');
    if (reset) reset.disabled = false;
  });
  app!.querySelector('#sibling-mount')?.replaceWith(siblingView);
  markExhibitStrip();
  // The callout to the Challenge stands under the hero, which was just drawn again.
  placeCallout();
}

async function init(): Promise<void> {
  const chain = await createDemoChain();
  const browserStore = await createTrustStore(chain.root.cert);
  const rootFingerprint = await trustAnchorFingerprint(chain.root.cert);

  const osStore: TrustStore = { trustedRoots: new Set() };
  const appStore: TrustStore = { trustedRoots: new Set([rootFingerprint]) };

  const state: AppState = {
    chain,
    selectedNode: 'leaf',
    // Filled in by recomputeValidation below, before the first render, and
    // re-derived from the live chain on every subsequent state change.
    validation: null,
    trustStores: {
      browser: browserStore,
      os: osStore,
      application: appStore,
    },
    trustContext: 'browser',
    tamperedNodes: new Set<CertNode>(),
    revokeViaCrl: false,
    revokeViaOcsp: false,
    revocationPolicy: 'allow-unknown',
    ocspScenario: 'none',
    compromisedCa: null,
    ctLog: await createCtLog(),
    ctTree: null,
    proofTarget: -1,
    latestSct: null,
    latestProof: null,
    latestProofRoot: null,
    latestConsistency: null,
    latestConsistencyValid: null,
    misissuance: null,
    pqMode: 'classical',
    rootFingerprint,
  };

  await recomputeValidation(state);
  render(state);
}

void init();
mountPkiChainChallenge(document.querySelector<HTMLElement>('#challenge')!);

