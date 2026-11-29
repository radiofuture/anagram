// Network matching: matching through the sealed matching service of the
// network (GET /api/enclave and the routes of shell/ui/routers/enclave.py).
// Compact Offer/Need table with inline composer, tagged proposal reasons,
// inferred indexed-work readings, and reveal cards.
import { html, useLayoutEffect, useRef, useState } from '../core/html.js';
import { t } from '../core/copy.js';
import { announce } from '../core/a11y.js';
import { invalidate, useResource, mutate } from '../core/resource.js';
import { fmtTime } from '../core/format.js';
import { once, reduced } from '../core/motion.js';
import { store } from '../core/store.js';
import {
  ActionButton,
  Card,
  Check,
  Disclosure,
  ErrorLine,
  Facts,
  Field,
  Screen,
  Section,
  StatusLine,
  Switch,
  TextArea,
  TextInput,
} from '../components/index.js';

const STATE = '/api/enclave';
const CONSENT = '/api/enclave/consent';
const TYPES = [
  'research_fit',
  'method_help',
  'instrument_access',
  'data_material_share',
  'replication',
  'co_supervision',
];

function call(method, path, body) {
  return mutate(method, path, body, { invalidate: [STATE] });
}

const typeName = (type) => (TYPES.includes(type) ? t(`netmatch.type_${type}`) : type);

function TrashIcon() {
  return html`
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" aria-hidden="true" focusable="false">
      <path d="M2.5 4h11M6 4V2.5h4V4M4.5 4l.5 9.5h6l.5-9.5M6.75 6.75v4.25M9.25 6.75v4.25" />
    </svg>`;
}

function TrashButton({ label, onClick, disabled }) {
  return html`
    <button type="button" class="ag-nm-trash" aria-label=${label} title=${label} disabled=${disabled} onClick=${onClick}>
      <${TrashIcon} />
    </button>`;
}

function SideTag({ side }) {
  const kind = side === 'offer' ? 'offer' : side === 'want' ? 'want' : 'reading';
  const key = side === 'offer' ? 'netmatch.tag_offer' : side === 'want' ? 'netmatch.tag_want' : 'netmatch.tag_other';
  return html`<span class=${`ag-nm-tag ag-nm-tag--${kind}`}>${t(key)}</span>`;
}

// ------------------------------------------------------------ connect

function Setup() {
  const [url, setUrl] = useState('');
  const [pins, setPins] = useState('');
  const [error, setError] = useState('');
  const save = async () => {
    let parsed;
    try {
      parsed = JSON.parse(pins);
    } catch {
      throw new Error(t('netmatch.pins_bad'));
    }
    await call('PUT', '/api/enclave/setup', { log_url: url, pins: parsed });
  };
  return html`
    <${Section} title=${t('netmatch.setup_title')}>
      <p class="rf-ui-help">${t('netmatch.setup_help')}</p>
      <${Field} id="nm-log" label=${t('netmatch.log_url')}><${TextInput} value=${url} onInput=${setUrl} /><//>
      <${Field} id="nm-pins" label=${t('netmatch.pins')} help=${t('netmatch.pins_help')}>
        <${TextArea} value=${pins} onInput=${setPins} rows=${6} />
      <//>
      <${ErrorLine} text=${error} />
      <div class="rf-ui-actions">
        <${ActionButton} label=${t('netmatch.save')} busyLabel=${t('netmatch.saving')} run=${save} errorTo=${setError} />
      </div>
    <//>`;
}

// ------------------------------------------------------------ lines

const makeLine = (text) => ({ class: 'method', match_types: ['T1'], scope: 'both', text });
const filled = (lines) => ({
  offers: (lines.offers || []).filter((l) => l.text.trim()),
  wants: (lines.wants || []).filter((l) => l.text.trim()),
});

/** Compact table editor with vertically aligned trash icons and a single inline composer. */
function LineEditor({ lines, setLines }) {
  const [side, setSide] = useState('offers');
  const [text, setText] = useState('');

  const rows = [
    ...(lines.offers || []).map((l, index) => ({ side: 'offers', tag: 'offer', index, text: l.text })),
    ...(lines.wants || []).map((l, index) => ({ side: 'wants', tag: 'want', index, text: l.text })),
  ];

  const edit = (rowSide, idx, value) =>
    setLines({ ...lines, [rowSide]: lines[rowSide].map((l, j) => (j === idx ? { ...l, text: value } : l)) });

  const remove = (rowSide, idx) => setLines({ ...lines, [rowSide]: lines[rowSide].filter((_, j) => j !== idx) });

  const canAdd = text.trim().length > 0 && (lines[side] || []).length < 10;

  const submit = (e) => {
    e.preventDefault();
    const cleaned = text.trim().slice(0, 140);
    if (!cleaned || (lines[side] || []).length >= 10) return;
    setLines({ ...lines, [side]: [...(lines[side] || []), makeLine(cleaned)] });
    setText('');
  };

  return html`
    ${
      rows.length > 0 &&
      html`
      <ul class="ag-nm-table">
        ${rows.map(
          (row, idx) => html`
          <li class="ag-nm-row" key=${`${row.side}-${row.index}`}>
            <${SideTag} side=${row.tag} />
            <input type="text" class="ag-nm-inline-input" maxLength=${140}
              aria-label=${t('netmatch.line', { n: idx + 1 })}
              value=${row.text}
              onInput=${(e) => edit(row.side, row.index, e.currentTarget.value)} />
            <${TrashButton} label=${t('netmatch.remove_line_name', { n: idx + 1 })}
              onClick=${() => remove(row.side, row.index)} />
          </li>`,
        )}
      </ul>`
    }
    <form class="ag-nm-composer" onSubmit=${submit}>
      <div class="ag-nm-side-toggle" role="group" aria-label=${t('netmatch.add_side')}>
        <button type="button" class="ag-nm-side-btn" aria-pressed=${side === 'offers' ? 'true' : 'false'}
          onClick=${() => setSide('offers')}>${t('netmatch.tag_offer')}</button>
        <button type="button" class="ag-nm-side-btn" aria-pressed=${side === 'wants' ? 'true' : 'false'}
          onClick=${() => setSide('wants')}>${t('netmatch.tag_want')}</button>
      </div>
      <input type="text" class="rf-ui-input" maxLength=${140}
        aria-label=${t('netmatch.add_input')}
        placeholder=${t(side === 'offers' ? 'netmatch.offer_placeholder' : 'netmatch.want_placeholder')}
        value=${text}
        onInput=${(e) => setText(e.currentTarget.value)} />
      <button type="submit" class="rf-ui-button rf-ui-button--secondary" disabled=${!canAdd}>${t('netmatch.add')}</button>
    </form>`;
}

/** Compact read-only table of active offers and needs. */
function LineTable({ draft }) {
  const rows = [
    ...(draft?.offers || []).map((l) => ({ tag: 'offer', text: l.text })),
    ...(draft?.wants || []).map((l) => ({ tag: 'want', text: l.text })),
  ];
  if (!rows.length) return null;
  return html`
    <ul class="ag-nm-table">
      ${rows.map(
        (row) => html`
        <li class="ag-nm-row ag-nm-row--readonly" key=${`${row.tag}-${row.text}`}>
          <${SideTag} side=${row.tag} />
          <span class="ag-nm-row-text">${row.text}</span>
        </li>`,
      )}
    </ul>`;
}

/** Inferred complementarity signals sent alongside offers/needs when drafted from local work. */
function InferredReadings({ readings }) {
  if (!readings?.length) return null;
  const labelOf = (kind) => {
    const key = `netmatch.reading_${kind}`;
    const resolved = t(key);
    return resolved === key ? kind : resolved;
  };
  return html`
    <${Disclosure} kind="details" summary=${t('netmatch.readings_title', { n: readings.length })}>
      <p class="rf-ui-help">${t('netmatch.readings_help')}</p>
      <ul class="ag-nm-readings">
        ${readings.map(
          (r, i) => html`
          <li key=${`${r.kind}-${i}`}>
            <span class="ag-nm-tag ag-nm-tag--reading">${labelOf(r.kind)}</span>
            <span>${r.text}</span>
          </li>`,
        )}
      </ul>
    <//>`;
}

/** The promise of the network, and the days of an answer. */
function Pledge({ c }) {
  return html`
    <blockquote class="ag-quote">${c.statement}</blockquote>
    <p class="rf-ui-help">${t('netmatch.answer_days', {
      days: c.answer_days[c.answer_days.length - 1],
      first: c.answer_days[0],
      second: c.answer_days[1],
    })}</p>`;
}

/**
 * Stage 1: add lines, read the promise, approve and start.
 */
function Start({ s }) {
  const consent = useResource(CONSENT);
  const [lines, setLines] = useState(() => {
    const d = s.draft || { offers: [], wants: [] };
    return {
      offers: (d.offers || []).filter((l) => l.text.trim()),
      wants: (d.wants || []).filter((l) => l.text.trim()),
    };
  });
  const [ambient, setAmbient] = useState(() => s.mode === 'ambient' && Boolean(s.can_ambient));
  const [error, setError] = useState('');
  const c = consent.data.value;
  const ready = filled(lines).offers.length + filled(lines).wants.length > 0;
  const start = async () => {
    try {
      await mutate('PUT', '/api/enclave/draft', filled(lines));
      await mutate('POST', '/api/enclave/approve', {
        statement_hash: c.statement_hash,
        ambient: Boolean(s.can_ambient && ambient),
      });
      await call('POST', '/api/enclave/on', { on: true });
    } catch (err) {
      await invalidate([STATE, CONSENT]);
      throw err;
    }
    announce(t('netmatch.started'));
  };
  const draft = async () => {
    const out = await call('POST', '/api/enclave/draft');
    setLines({
      offers: (out.draft?.offers || []).filter((l) => l.text.trim()),
      wants: (out.draft?.wants || []).filter((l) => l.text.trim()),
    });
  };
  return html`
    <${Section} title=${t('netmatch.lines_title')}>
      <${LineEditor} lines=${lines} setLines=${setLines} />
      <${InferredReadings} readings=${s.readings} />
      <div class="rf-ui-actions">
        <${ActionButton} kind="secondary" label=${t('netmatch.draft')} busyLabel=${t('netmatch.drafting')} run=${draft} errorTo=${setError} />
      </div>
    <//>
    <${Section} title=${t('netmatch.consent_title')}>
      <div class="rf-task-panel ag-nm-pledge">
        ${c && html`<${Pledge} c=${c} />`}
        ${
          s.can_ambient &&
          html`
            <${Check} id="nm-ambient" label=${t('netmatch.ambient_opt_in')} checked=${ambient} onChange=${setAmbient} />
            <p class="rf-ui-help">${t('netmatch.ambient_opt_in_help')}</p>
          `
        }
        <${ErrorLine} text=${error || (consent.error.value ? consent.error.value.message : '')} />
        <div class="rf-ui-actions">
          <${ActionButton} label=${t('netmatch.start')} busyLabel=${t('netmatch.starting')} run=${start} errorTo=${setError}
            disabled=${!c || !ready} />
        </div>
      </div>
    <//>`;
}

/** Stage 2, the settings that a person rarely changes: the weekly cap, a check now. */
function WeeklyCap({ value }) {
  const consent = useResource(CONSENT);
  const [error, setError] = useState('');
  const c = consent.data.value;
  if (!c) return null;
  const options = Array.from({ length: c.weekly_cap_max }, (_, i) => i + 1);
  return html`
    <${Field} id="nm-cap" label=${t('netmatch.weekly_cap')} help=${t('netmatch.weekly_cap_help', { max: c.weekly_cap_max })}>
      <select id="nm-cap" class="rf-ui-input" value=${Math.min(value, c.weekly_cap_max)}
        onChange=${(e) => call('PUT', '/api/enclave/weekly-cap', { weekly_cap: Number(e.target.value) }).catch((x) => setError(x.message))}>
        ${options.map((n) => html`<option value=${n}>${n}</option>`)}
      </select>
    <//>
    <${ErrorLine} text=${error} />`;
}

/** Stage 2, edit lines inline and re-approve. */
function Change({ s }) {
  const consent = useResource(CONSENT);
  const [lines, setLines] = useState(() => ({
    offers: [...(s.draft?.offers || [])],
    wants: [...(s.draft?.wants || [])],
  }));
  const [error, setError] = useState('');
  const c = consent.data.value;
  const approve = async () => {
    await mutate('PUT', '/api/enclave/draft', filled(lines));
    await call('POST', '/api/enclave/approve', { statement_hash: c.statement_hash });
    announce(t('netmatch.changed'));
  };
  return html`
    <${LineEditor} lines=${lines} setLines=${setLines} />
    ${c && html`<${Pledge} c=${c} />`}
    <${ErrorLine} text=${error} />
    <div class="rf-ui-actions">
      <${ActionButton} label=${t('netmatch.approve_new')} busyLabel=${t('netmatch.approving')} run=${approve} errorTo=${setError}
        disabled=${!c} />
    </div>`;
}

/** Ambient mode table with direct trash-icon removal. */
function AmbientLineList({ draft, setError }) {
  const [busyText, setBusyText] = useState('');
  const rows = [
    ...(draft?.offers || []).map((l) => ({ tag: 'offer', text: l.text })),
    ...(draft?.wants || []).map((l) => ({ tag: 'want', text: l.text })),
  ];
  const remove = async (text) => {
    setBusyText(text);
    setError('');
    try {
      await call('POST', '/api/enclave/draft/archive-line', { text });
      announce(t('netmatch.ambient_removed'));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyText('');
    }
  };
  return html`
    <p class="rf-ui-help">${t('netmatch.ambient_lines_help')}</p>
    <ul class="ag-nm-table">
      ${rows.map(
        (row, idx) => html`
        <li class="ag-nm-row" key=${`${row.tag}-${row.text}`}>
          <${SideTag} side=${row.tag} />
          <span class="ag-nm-row-text">${row.text}</span>
          <${TrashButton} label=${t('netmatch.remove_line_name', { n: idx + 1 })}
            disabled=${busyText === row.text}
            onClick=${() => remove(row.text)} />
        </li>`,
      )}
    </ul>`;
}

/** Stage 2: matching is on. The approved lines, inferred readings, and quiet controls. */
function On({ s }) {
  const [error, setError] = useState('');
  const [editing, setEditing] = useState(false);
  const isAmbient = s.mode === 'ambient';
  const switchManual = async () => {
    await call('POST', '/api/enclave/mode/manual');
    announce(t('netmatch.switched_manual'));
  };
  return html`
    <${Section} title=${t('netmatch.on_title')}>
      <${StatusLine} state="active" text=${t(isAmbient ? 'netmatch.ambient_on_status' : 'netmatch.on_status')} />
      ${!isAmbient && !s.draft_approved && html`<${StatusLine} state="pending" text=${t('netmatch.draft_not_approved')} />`}
      ${
        isAmbient
          ? html`
            <${AmbientLineList} draft=${s.draft} setError=${setError} />
            <div class="rf-ui-actions">
              <${ActionButton} kind="quiet" label=${t('netmatch.switch_manual')} busyLabel=${t('netmatch.switching_manual')}
                run=${switchManual} errorTo=${setError} />
            </div>`
          : html`
            ${!editing && html`<${LineTable} draft=${s.draft} />`}
            <${InferredReadings} readings=${s.readings} />
            <${Disclosure} kind="add" summary=${t('netmatch.change')} onToggle=${setEditing}><${Change} s=${s} /><//>`
      }
      ${isAmbient && html`<${InferredReadings} readings=${s.readings} />`}
      <${Disclosure} kind="add" summary=${t('netmatch.settings')}>
        <${WeeklyCap} value=${s.weekly_cap} />
        <div class="rf-ui-actions">
          <${ActionButton} kind="secondary" label=${t('netmatch.run')} busyLabel=${t('netmatch.running')}
            run=${() => call('POST', '/api/enclave/run')} errorTo=${setError} />
        </div>
        <${Switch} id="nm-on" label=${t('netmatch.on')} checked=${s.on}
          onChange=${(on) => call('POST', '/api/enclave/on', { on }).catch((e) => setError(e.message))} />
        <p class="rf-ui-help">${t('netmatch.off_help')}</p>
      <//>
      <${ErrorLine} text=${error} />
    <//>`;
}

// ------------------------------------------------------------ proposals

function ownCard() {
  const o = store.overview.value || {};
  return {
    name: o.name || '',
    institution: o.institution?.name || '',
    email: o.email || '',
    lab: o.lab?.name || '',
    orcid: o.orcid || '',
  };
}

const REQUIRED = ['name', 'institution', 'email'];

function Answer({ item }) {
  const [card, setCard] = useState(ownCard);
  const [editing, setEditing] = useState(() => REQUIRED.some((k) => !ownCard()[k]));
  const [error, setError] = useState('');
  const field = (k) => html`
    <${Field} id=${`nm-${item.id}-${k}`} label=${t(`netmatch.card_${k}`)}>
      <${TextInput} value=${card[k]} onInput=${(v) => setCard({ ...card, [k]: v })} />
    <//>`;
  const send = (choice) => () =>
    call('POST', '/api/enclave/answer', {
      proposal: item.id,
      choice,
      card: choice === 'yes' ? { ...card, lab: card.lab || null, orcid: card.orcid || null } : null,
    });
  const summary = [card.name, card.lab, card.institution, card.email, card.orcid].filter(Boolean).join(' · ');
  return html`
    <div class="ag-nm-card">
      ${
        editing
          ? html`
            <p class="rf-ui-help">${t('netmatch.card_intro')}</p>
            ${field('name')}${field('institution')}${field('email')}${field('lab')}${field('orcid')}`
          : html`
            <div class="ag-nm-card-head">
              <div>
                <p class="rf-ui-help">${t('netmatch.card_intro')}</p>
                <p class="ag-nm-card-line">${summary}</p>
              </div>
              <button type="button" class="rf-ui-button rf-ui-button--quiet" onClick=${() => setEditing(true)}>${t('netmatch.card_edit')}</button>
            </div>`
      }
    </div>
    <${ErrorLine} text=${error} />
    <div class="ag-nm-answer-bar">
      <${ActionButton} kind=${item.choice === 'yes' || item.choice === 'unset' ? 'primary' : 'secondary'}
        class=${item.choice === 'yes' ? 'ag-nm-chosen' : undefined}
        aria-pressed=${item.choice === 'yes' ? 'true' : 'false'}
        label=${t('netmatch.yes')} run=${send('yes')} errorTo=${setError} />
      <${ActionButton} kind=${item.choice === 'not_now' ? 'primary' : 'secondary'}
        class=${item.choice === 'not_now' ? 'ag-nm-chosen' : undefined}
        aria-pressed=${item.choice === 'not_now' ? 'true' : 'false'}
        label=${t('netmatch.not_now')} run=${send('not_now')} errorTo=${setError} />
      <${ActionButton} kind=${item.choice === 'no' ? 'primary' : 'secondary'}
        class=${item.choice === 'no' ? 'ag-nm-chosen' : undefined}
        aria-pressed=${item.choice === 'no' ? 'true' : 'false'}
        label=${t('netmatch.no')} run=${send('no')} errorTo=${setError} />
    </div>`;
}

function DeclineArchive({ reasons }) {
  const [archived, setArchived] = useState(() => new Set());
  const [busyText, setBusyText] = useState('');
  const [error, setError] = useState('');
  if (!reasons?.length) return null;
  const archive = async (text) => {
    setBusyText(text);
    setError('');
    try {
      await call('POST', '/api/enclave/draft/archive-line', { text });
      setArchived((prev) => new Set([...prev, text]));
      announce(t('netmatch.decline_archived'));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyText('');
    }
  };
  return html`
    <div class="ag-nm-card">
      <p class="rf-ui-help">${t('netmatch.decline_archive_help')}</p>
      <ul class="ag-nm-reasons ag-nm-reasons--removable">
        ${reasons.map(
          (r) => html`
            <li key=${r}>
              <span>${r}</span>
              ${
                archived.has(r)
                  ? html`<${StatusLine} state="done" text=${t('netmatch.decline_archived')} />`
                  : html`<${TrashButton} label=${t('netmatch.decline_archive_action')} disabled=${busyText === r} onClick=${() => archive(r)} />`
              }
            </li>`,
        )}
      </ul>
      <${ErrorLine} text=${error} />
    </div>`;
}

function Proposal({ item }) {
  const out = item.next_checkpoint && fmtTime(item.next_checkpoint);
  const chosen = item.choice !== 'unset' && item.choice !== 'sent';
  const matched = item.reason_items?.length
    ? item.reason_items
    : (item.reasons || []).map((text) => ({ side: 'other', text }));
  return html`
    <${Card} title=${t('netmatch.proposal', { type: typeName(item.type) })} meta=${t('netmatch.until', { date: fmtTime(item.answer_by) })}>
      <p class="rf-ui-help">${t('netmatch.reasons')}</p>
      <ul class="ag-nm-reasons">
        ${matched.map(
          (m, idx) => html`
          <li key=${`${m.side}-${idx}`}>
            <${SideTag} side=${m.side} />
            <span>${m.text}</span>
          </li>`,
        )}
      </ul>
      ${
        item.choice === 'sent'
          ? html`<p>${t('netmatch.sent')}</p>`
          : html`
          ${
            chosen
              ? html`<${StatusLine} state="pending" text=${t(`netmatch.chose_${item.choice}`, { date: out || '' })} />`
              : html`<p class="rf-ui-help">${t('netmatch.unset')}</p>`
          }
          <${Answer} item=${item} />
          ${item.choice === 'no' && html`<${DeclineArchive} reasons=${item.reasons} />`}`
      }
    <//>`;
}

// ------------------------------------------------------------ the meeting

const SEEN = 'anagram.met';

function seen(id) {
  try {
    const all = JSON.parse(localStorage.getItem(SEEN) || '[]');
    if (all.includes(id)) return true;
    localStorage.setItem(SEEN, JSON.stringify([...all, id].slice(-200)));
  } catch {
    // No storage: the motion plays each time. Nothing else depends on it.
  }
  return false;
}

function shuffle(text, n) {
  const order = Array.from({ length: n }, (_, i) => i);
  let h = 2166136261;
  for (const ch of text) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  for (let i = order.length - 1; i > 0; i -= 1) {
    h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0;
    const j = h % (i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  return order;
}

const SIMPLE = /^[\p{Script=Latin}\p{Script=Greek}\p{Script=Cyrillic}\s.'’-]+$/u;
const MARK = /\p{M}/u;

function letters(name) {
  if (typeof Intl.Segmenter !== 'function') return null;
  const text = name.normalize('NFC');
  if (!SIMPLE.test(text) || MARK.test(text)) return null;
  return [...new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text)].map((g) => g.segment);
}

function MetName({ name, animate }) {
  const ref = useRef(null);
  const [moving, setMoving] = useState(() => {
    if (!animate || reduced.value) return null;
    return letters(name);
  });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !moving) return;
    const spans = [...el.querySelectorAll('[data-l]')];
    const x = spans.map((l) => l.getBoundingClientRect().left);
    const order = shuffle(name, spans.length);
    const runs = spans.map((l, i) =>
      l.animate(
        [
          { transform: `translate(${x[order[i]] - x[i]}px, ${i % 2 ? -0.35 : 0.35}em)`, opacity: 0.25 },
          { transform: 'none', opacity: 1 },
        ],
        { duration: 900, delay: 260 + i * 28, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'backwards' },
      ),
    );
    Promise.all(runs.map((r) => r.finished))
      .then(() => setMoving(null))
      .catch(() => setMoving(null));
  }, [moving]);
  if (!moving) return html`${name}`;
  const words = [[]];
  moving.forEach((g, k) => {
    if (/\s/.test(g)) words.push(' ', []);
    else words[words.length - 1].push({ g, k });
  });
  return html`
    <span class="ag-nm-sr">${name}</span>
    <span class="ag-nm-name" ref=${ref} aria-hidden="true">${words.map((w) =>
      typeof w === 'string'
        ? w
        : html`<span class="ag-nm-word">${w.map(({ g, k }) => html`<span key=${k} data-l>${g}</span>`)}</span>`,
    )}</span>`;
}

function Reveal({ item }) {
  const ref = useRef(null);
  const [fresh] = useState(() => Boolean(item.id && !seen(item.id)));
  useLayoutEffect(() => {
    if (fresh && ref.current) once(ref.current, 'ag-m-proof');
  }, []);
  const p = item.card_of_peer;
  return html`
    <article class="ag-card ag-nm-met" ref=${ref} aria-label=${t('netmatch.reveal', { name: p.name })}>
      <p class="ag-nm-met-lead">${t('netmatch.reveal_lead', { type: typeName(item.type) })}</p>
      <h3 class="ag-nm-met-name"><${MetName} name=${p.name} animate=${fresh} /></h3>
      <${Facts} rows=${[
        [t('netmatch.peer_institution'), p.institution],
        [t('netmatch.peer_lab'), p.lab],
        [t('netmatch.peer_email'), p.email],
        [t('netmatch.peer_orcid'), p.orcid],
        [t('netmatch.node'), item.node?.affiliation],
      ]} />
    </article>`;
}

function Item({ item }) {
  if (item.kind === 'reveal') return html`<${Reveal} item=${item} />`;
  if (item.kind === 'proposal') return html`<${Proposal} item=${item} />`;
  return html`<${Card} title=${t('netmatch.ended')} />`;
}

// ------------------------------------------------------------ screen

function View() {
  const state = useResource(STATE, { topics: ['enclave.changed'] });
  return html`
    <${Screen} title=${t('netmatch.title')} resources=${[state]}>
      ${() => {
        const s = state.data.value;
        if (!s.set_up) return html`<${Setup} />`;
        const cards = s.cards.filter((c) => c.kind !== 'empty');
        const met = cards.filter((c) => c.kind === 'reveal');
        const open = cards.filter((c) => c.kind !== 'reveal' && c.choice !== 'sent');
        const sent = cards.filter((c) => c.kind === 'proposal' && c.choice === 'sent');
        return html`
          ${s.simulated && html`<p class="ag-nm-mode-badge" role="note">${t('netmatch.simulated')}</p>`}
          ${
            met.length + open.length + sent.length > 0 &&
            html`
            <${Section} title=${t('netmatch.cards_title')}>
              ${[...met, ...open].map((c) => html`<${Item} key=${c.id || c.kind} item=${c} />`)}
              ${
                sent.length > 0 &&
                html`
                <${Disclosure} kind="details" summary=${t('netmatch.sent_count', { n: sent.length })}>
                  ${sent.map((c) => html`<${Item} key=${c.id} item=${c} />`)}
                <//>`
              }
            <//>`
          }
          ${s.on ? html`<${On} s=${s} />` : html`<${Start} s=${s} />`}
          ${s.on && !cards.length && html`<p class="rf-ui-help">${t('netmatch.no_cards')}</p>`}`;
      }}
    <//>`;
}

export const screen = { id: 'netmatch', path: '/network-matching', nav: { group: 'main', order: 45 }, View };
