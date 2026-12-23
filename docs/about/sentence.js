// The sentence Raed composes for a record, cut into its phrases, each beside the field it came from.
// The words are the engine's own: this file only finds where each phrase begins and ends, so it cannot say anything the site does not say.
import { summaryAr, SEV_AR } from '../assets/engine/arabic.js';
import { cweAr } from '../assets/engine/cwe.js';
import { parse, vector, score, severity } from '../assets/engine/cvss.js';

export { SEV_AR, vector };
const plain = (s) => s.replace(/[\u2068\u2069]/g, '');
const HOW = ['AV', 'PR', 'UI'], HARM = ['C', 'I', 'A'];
// The engine is asked for a sentence about these metrics alone, and the phrases are what stands between its fixed words.
const phrases = (m, keys) => { const s = plain(summaryAr({ vec: keys.map((k) => `${k}:${m[k]}`).join('/') })); const hit = /(?:استغلالها|وتمس) (.+?)، ولم/.exec(s); return hit ? hit[1].split(' و') : []; };

export function record(vec, cwe, vendor, product) {
  const m = parse(vec).m, s = score(m);
  return { m, vec, c: [cwe], v: vendor, r: product, s, sv: severity(s) };
}

export function cut(it) {
  const { m } = it, level = HARM.some((k) => m[k] === 'H') ? 'H' : 'L', harm = HARM.filter((k) => m[k] === level);
  const how = phrases(m, HOW), hurt = harm.length ? phrases(m, harm) : [];
  const marks = [[cweAr(it.c[0]).name, it.c[0]], it.r && [it.r, 'product'], it.v && [it.v, 'vendor'],
    ...HOW.map((k, i) => [how[i], `${k}:${m[k]}`, k]), ...harm.map((k, i) => [hurt[i], `${k}:${m[k]}`, k]),
    [it.s.toFixed(1), 'baseScore'], [SEV_AR[it.sv], 'baseSeverity']].filter(Boolean);
  const text = plain(summaryAr(it)), out = []; let at = 0;
  for (const [words, code, key] of marks) {
    const i = text.indexOf(words, at); if (i < 0) throw new Error(`«${words}» is not in «${text}»`);
    const from = text.lastIndexOf(' ', i) + 1;                       // a letter joined to the word goes with it: «بسرية»، «وسلامتها»
    if (from > at) out.push([text.slice(at, from)]);
    out.push([text.slice(from, i + words.length), code, key || code]); at = i + words.length;
  }
  out.push([text.slice(at)]);
  return { text, parts: out };
}

export const html = (parts, changed) => parts.map(([t, code, key]) => (code ? `<span${key === changed ? ' class="new"' : ''}>${/[A-Za-z]/.test(t) ? `<bdi>${t}</bdi>` : t}</span><small aria-hidden="true">${code}</small>` : t)).join('');

// The same sentence for a reader of the English page.
const EN = {
  c: { 'CWE-22': 'path traversal', 'CWE-79': 'cross-site scripting', 'CWE-89': 'SQL injection', 'CWE-862': 'missing authorization', 'CWE-416': 'use after free', 'CWE-502': 'deserialization of untrusted data', 'CWE-78': 'operating system command injection' },
  AV: { N: 'over the network', A: 'from the neighbouring network', L: 'with local access to the device', P: 'with the device in hand' },
  PR: { N: 'without any privileges', L: 'with the privileges of an ordinary user', H: 'with high privileges' },
  UI: { N: 'without any action by a user', R: 'with some action by a user' },
};
export const KINDS = Object.keys(EN.c);
export function english(it) {
  const { m } = it, hard = HARM.some((k) => m[k] === 'H'), on = (k) => m[k] === (hard ? 'H' : 'L');
  const data = [on('C') && 'confidentiality', on('I') && 'integrity'].filter(Boolean).join(' and '), harm = [data && `the ${data} of data`, on('A') && 'the availability of the service'].filter(Boolean).join(' and ');
  return `A flaw of the type “${EN.c[it.c[0]]}”${it.r ? ` in ${it.r} from ${it.v}` : ''}. It can be exploited ${EN.AV[m.AV]}, ${EN.PR[m.PR]} and ${EN.UI[m.UI]}${harm ? `, and it ${hard ? 'harms' : 'partly harms'} ${harm}` : ''}. Its severity is ${it.s.toFixed(1)} out of 10, which is ${{ CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', NONE: 'none' }[it.sv]}.`;
}
