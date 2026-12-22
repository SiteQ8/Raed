// Writes the weekly digest for every complete week (Sunday to Saturday, Kuwait time) held in the data window.
// A digest, once written, is kept, so the archive grows past the 30 day window.

import { readFile, writeFile, mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { nVuln, dateAr, iso } from '../docs/assets/engine/arabic.js';
import { cweAr } from '../docs/assets/engine/cwe.js';

const ROOT = new URL('..', import.meta.url).pathname;
const DATA = join(ROOT, 'docs/data');
const WEEKS = join(DATA, 'weeks');
const readJSON = async (p, f = null) => { try { return JSON.parse(await readFile(p, 'utf8')); } catch { return f; } };

function isoWeek(d) {
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const day = (t.getUTCDay() + 6) % 7;
  t.setUTCDate(t.getUTCDate() - day + 3);
  const y = t.getUTCFullYear();
  const jan4 = new Date(Date.UTC(y, 0, 4));
  const w = 1 + Math.round(((t - jan4) / 864e5 - 3 + ((jan4.getUTCDay() + 6) % 7)) / 7);
  return { y, w, id: `${y}-W${String(w).padStart(2, '0')}` };
}
const ymd = (d) => d.toISOString().slice(0, 10);

// The week starts on Sunday, as it does in Kuwait and across the Gulf. It keeps the number of the
// ISO week its Monday falls in, so the archive numbering carries on without a break.
function weekStartingSunday(sunday) {
  const monday = new Date(sunday); monday.setUTCDate(monday.getUTCDate() + 1);
  return isoWeek(monday);
}

// The words of a digest come from its own stored numbers, so a better wording reaches the old digests too.
function wordsAr(w) {
  const num = (n) => n.toLocaleString('en-US');
  const name = (id) => cweAr(id)?.name || id;
  const lineAr = `في الأسبوع من ${dateAr(w.from, { year: false })} إلى ${dateAr(w.to)} نشرت ${w.total === 2 ? 'ثغرتان جديدتان' : `${nVuln(w.total)} جديدة`}، منها ${num(w.sev.CRITICAL)} حرجة و${num(w.sev.HIGH)} عالية الخطورة، ${w.kevAdded.length ? `وأضيفت إلى قائمة الثغرات المستغلة فعليا ${nVuln(w.kevAdded.length)}` : 'ولم يضف شيء إلى قائمة الثغرات المستغلة فعليا'}.`;
  const p = [];
  const pct = w.total ? Math.round(((w.sev.CRITICAL + w.sev.HIGH) / w.total) * 100) : 0;
  p.push(`الثغرات الحرجة والعالية ${iso(pct + '%')} من سجلات الأسبوع${w.unscored ? `، وبقيت ${nVuln(w.unscored)} دون تقييم للخطورة حتى صدور النشرة` : ''}.`);
  const [c1, c2] = w.cwe;
  if (c1) p.push(`وأكثر أنواع الضعف تكرارا ${name(c1[0])} بعدد ${num(c1[1])}${c2 ? `، ثم ${name(c2[0])} بعدد ${num(c2[1])}` : ''}.`);
  const [v1, v2] = w.vendors;
  if (v1) p.push(`وأكثر الموردين ورودا في السجلات ${iso(v1[0])} بعدد ${num(v1[1])}${v2 ? `، يليه ${iso(v2[0])} بعدد ${num(v2[1])}` : ''}.`);
  if (w.kevAdded.length) {
    const ra = w.kevAdded.filter((k) => k.ra).length;
    p.push(`وأدرجت CISA خلال الأسبوع ${nVuln(w.kevAdded.length)} في قائمتها للثغرات المستغلة فعليا${ra ? `، ${ra === 1 ? 'واحدة منها يعرف استخدامها' : ra === 2 ? 'اثنتان منها يعرف استخدامهما' : `${ra} منها يعرف استخدامها`} في حملات الفدية` : ''}، فتقدم معالجتها على غيرها.`);
  }
  const e = w.epssTop[0];
  if (e) p.push(`وأعلى ثغرات الأسبوع احتمالا للاستغلال بحسب نظام EPSS هي ${iso(e.i)} باحتمال ${iso(String(Number((e.e * 100).toFixed(1))) + '%')} خلال الثلاثين يوما المقبلة.`);
  return { titleAr: `الأسبوع ${w.w} من ${w.y}`, lineAr, paragraphsAr: p };
}

async function main() {
  await mkdir(WEEKS, { recursive: true });
  const index = await readJSON(join(DATA, 'index.json'), { days: [] });
  const kev = await readJSON(join(DATA, 'kev.json'), []);
  const dayFiles = (index.days || []).map((d) => d.d).sort();
  if (!dayFiles.length) return;
  const first = dayFiles[0];
  // Weeks run Sunday to Saturday in Kuwait time.
  const now = new Date(Date.now() + 3 * 3600 * 1000);
  // Last Saturday that has fully passed. On Saturday itself the week is not complete yet.
  const lastSaturday = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  lastSaturday.setUTCDate(lastSaturday.getUTCDate() - ((lastSaturday.getUTCDay() + 1) % 7 || 7));

  const existing = new Set((await readdir(WEEKS)).filter((f) => /W\d+\.json$/.test(f)).map((f) => f.replace('.json', '')));
  const made = [];
  for (let end = new Date(lastSaturday); ; end.setUTCDate(end.getUTCDate() - 7)) {
    const start = new Date(end); start.setUTCDate(start.getUTCDate() - 6);
    if (ymd(start) < first) break;
    const wk = weekStartingSunday(start);
    if (existing.has(wk.id) && !process.argv.includes('--rewrite')) continue;
    const items = [];
    for (let d = new Date(start); d <= end; d.setUTCDate(d.getUTCDate() + 1)) {
      items.push(...(await readJSON(join(DATA, 'days', `${ymd(d)}.json`), [])));
    }
    const live = items.filter((x) => !x.st);
    const sev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, NONE: 0 };
    for (const it of live) if (it.sv && sev[it.sv] != null) sev[it.sv]++;
    const unscored = live.filter((x) => !x.sv).length;
    const count = (arr, key) => { const m = new Map(); for (const it of arr) { const k = key(it); if (k) m.set(k, (m.get(k) || 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]); };
    const cwe = count(live, (x) => (x.c || [])[0]).slice(0, 8);
    const vendors = count(live, (x) => x.v).slice(0, 8);
    const kevAdded = kev.filter((k) => k.da >= ymd(start) && k.da <= ymd(end));
    const top = [...live].filter((x) => x.s != null).sort((a, b) => b.s - a.s || (b.e || 0) - (a.e || 0)).slice(0, 10);
    const epssTop = [...live].filter((x) => x.e != null).sort((a, b) => b.e - a.e).slice(0, 8);
    const out = {
      id: wk.id, y: wk.y, w: wk.w, from: ymd(start), to: ymd(end), generated: new Date().toISOString().slice(0, 10),
      titleAr: '', lineAr: '', paragraphsAr: [], total: live.length, rejected: items.length - live.length, sev, unscored,
      cwe, vendors, kevAdded, top, epssTop,
    };
    await writeFile(join(WEEKS, `${wk.id}.json`), JSON.stringify(Object.assign(out, wordsAr(out))) + '\n');
    made.push(wk.id);
  }
  const all = [];
  for (const f of (await readdir(WEEKS)).filter((f) => /W\d+\.json$/.test(f)).sort().reverse()) {
    const w = await readJSON(join(WEEKS, f));
    const was = JSON.stringify(w);
    Object.assign(w, wordsAr(w));
    if (JSON.stringify(w) !== was) await writeFile(join(WEEKS, f), JSON.stringify(w) + '\n');
    all.push({ id: w.id, titleAr: w.titleAr, lineAr: w.lineAr, from: w.from, to: w.to });
  }
  await writeFile(join(WEEKS, 'index.json'), JSON.stringify(all) + '\n');
  console.log(made.length ? `wrote ${made.join(', ')}` : 'no new week to write');
}

main().catch((e) => { console.error(e); process.exit(1); });
