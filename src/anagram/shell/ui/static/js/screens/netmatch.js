// Network matching: matching through the sealed matching service of the
// network (GET /api/enclave and the routes of shell/ui/routers/enclave.py).
// One unified "What Anagram matches on" panel with scope strip, ambient toggle,
// Offer/Need table + inline composer, searchable background memory, and
// proposal cards with local file provenance chips and inline Forget pruning.
import { html, useEffect, useLayoutEffect, useMemo, useRef, useState } from '../core/html.js';
import { t, tx } from '../core/copy.js';
import { announce } from '../core/a11y.js';
import { invalidate, useResource, mutate } from '../core/resource.js';
import { href } from '../core/router.js';
import { fmtTime } from '../core/format.js';
import { once, reduced } from '../core/motion.js';
import { store } from '../core/store.js';
import {
  ActionButton,
  Button,
  Card,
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
const SUMMARY = '/api/enclave/summary';
const DISCOVER = '/api/enclave/discover';
const CONSENT = '/api/enclave/consent';
const PROFILE_KEYS = {
  'gcp-cs': 'gcp_cs',
  'raw-tdx': 'raw_tdx',
  'raw-snp': 'raw_snp',
  simulated: 'simulated',
};
const TYPES = [
  'research_fit',
  'method_help',
  'instrument_access',
  'data_material_share',
  'replication',
  'co_supervision',
];
const READING_KINDS = ['stuck_on', 'tacit_skill', 'negative_result', 'trajectory', 'asks', 'offers', 'stage'];

function call(method, path, body) {
  return mutate(method, path, body, { invalidate: [STATE, SUMMARY] });
}

const typeName = (type) => (TYPES.includes(type) ? t(`netmatch.type_${type}`) : type);
const readingKindName = (kind) => (READING_KINDS.includes(kind) ? t(`netmatch.reading_${kind}`) : kind);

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

function RefreshIcon() {
  return html`
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" aria-hidden="true" focusable="false">
      <path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.7M13.5 2.5v3h-3" />
    </svg>`;
}

function SideTag({ side }) {
  const kind = side === 'offer' ? 'offer' : side === 'want' ? 'want' : 'reading';
  const key = side === 'offer' ? 'netmatch.tag_offer' : side === 'want' ? 'netmatch.tag_want' : 'netmatch.tag_other';
  return html`<span class=${`ag-nm-tag ag-nm-tag--${kind}`}>${t(key)}</span>`;
}

// ------------------------------------------------------------ connect

const profileName = (profile) => (PROFILE_KEYS[profile] ? t(`netmatch.profile_${PROFILE_KEYS[profile]}`) : profile);

function ManualSetupForm({ error, setError }) {
  const [url, setUrl] = useState('');
  const [pins, setPins] = useState('');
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
    <p class="rf-ui-help">${t('netmatch.setup_help')}</p>
    <${Field} id="nm-log" label=${t('netmatch.log_url')}><${TextInput} value=${url} onInput=${setUrl} /><//>
    <${Field} id="nm-pins" label=${t('netmatch.pins')} help=${t('netmatch.pins_help')}>
      <${TextArea} value=${pins} onInput=${setPins} rows=${6} />
    <//>
    <${ErrorLine} text=${error} />
    <div class="rf-ui-actions">
      <${ActionButton} label=${t('netmatch.save')} busyLabel=${t('netmatch.saving')} run=${save} errorTo=${setError} />
    </div>`;
}

function Setup() {
  const discovered = useResource(DISCOVER);
  const [error, setError] = useState('');
  const [manualError, setManualError] = useState('');
  const found = discovered.data.value;

  if (found?.available) {
    const connect = async () => {
      await call('PUT', '/api/enclave/setup', { log_url: found.log_url, pins: found.pins });
    };
    const isSimulated = Boolean(found.simulated);
    return html`
      <${Section} title=${t('netmatch.setup_title')}>
        <p class="rf-ui-help">${t('netmatch.discover_help')}</p>
        ${isSimulated && html`<${StatusLine} state="pending" text=${t('netmatch.discover_simulated_warn')} />`}
        <${Facts} rows=${[
          [t('netmatch.discover_network'), found.network],
          [t('netmatch.discover_protection'), profileName(found.profile)],
          [t('netmatch.log_url'), found.log_url],
          [
            t('netmatch.discover_witnesses'),
            t('netmatch.discover_witnesses_summary', {
              total: found.witness_count,
              independent: found.independent_witnesses,
            }),
          ],
          [t('netmatch.discover_fingerprint'), html`<code class="ag-nm-fingerprint">${found.fingerprint}</code>`],
        ]} />
        <p class="rf-ui-help">${t('netmatch.discover_fingerprint_help')}</p>
        <${ErrorLine} text=${error} />
        <div class="rf-ui-actions">
          <${ActionButton}
            kind=${isSimulated ? 'secondary' : 'primary'}
            label=${t(isSimulated ? 'netmatch.connect_simulated' : 'netmatch.connect')}
            busyLabel=${t('netmatch.connecting')}
            run=${connect}
            errorTo=${setError} />
        </div>
        <${Disclosure} kind="details" summary=${t('netmatch.manual_setup')}>
          <${ManualSetupForm} error=${manualError} setError=${setManualError} />
        <//>
      <//>`;
  }

  return html`
    <${Section} title=${t('netmatch.setup_title')}>
      <${ManualSetupForm} error=${manualError} setError=${setManualError} />
    <//>`;
}

// ------------------------------------------------------------ unified matching panel

const makeLine = (text, side, scope = 'both') => ({
  class: side === 'wants' ? 'skill' : 'method',
  match_types: ['T1'],
  scope,
  text,
});

const normalizeDraft = (draft) => ({
  offers: (draft?.offers || []).filter((l) => l.text.trim()),
  wants: (draft?.wants || []).filter((l) => l.text.trim()),
});

const lineCount = (lines) => (lines.offers?.length || 0) + (lines.wants?.length || 0);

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

/** Top scope bar showing indexed scope boundary, optional refresh icon, and ambient toggle. */
function ScopeStrip({ scope, showToggle, ambientChecked, ambientBusy, onToggle, showRefresh, refreshBusy, onRefresh }) {
  const count = scope?.own_work_count || 0;
  const sources = scope?.source_count || 0;
  const manage = html`<a class="ag-nm-scope-link" href=${href('sources')}>${t('netmatch.manage_sources')}</a>`;
  const summary =
    count > 0
      ? tx('netmatch.scope_summary', {
          items: t('netmatch.scope_items', { n: count }),
          sources: t('netmatch.scope_sources', { n: sources }),
          manage,
        })
      : tx('netmatch.scope_empty', { manage });
  const refreshLabel = t(refreshBusy ? 'netmatch.drafting' : 'netmatch.draft');
  return html`
    <div class="ag-nm-scope">
      <p class="ag-nm-scope-text">${summary}</p>
      <div class="ag-nm-scope-actions">
        ${
          showRefresh &&
          html`
          <button type="button" class="ag-nm-refresh" aria-label=${refreshLabel} title=${t('netmatch.draft')}
            disabled=${refreshBusy} onClick=${onRefresh}>
            <${RefreshIcon} />
          </button>`
        }
        ${
          showToggle &&
          html`
          <div class="ag-nm-scope-toggle">
            <${Switch} id="nm-ambient" label=${t('netmatch.ambient_toggle')}
              checked=${ambientChecked} disabled=${ambientBusy} onChange=${onToggle} />
          </div>`
        }
      </div>
    </div>`;
}

/** Matching reach toggle: across network (`both`) vs institution only (`inside`). */
function MatchingReach({ value, busy, onChange }) {
  const reach = value === 'inside' ? 'inside' : 'both';
  return html`
    <div class="ag-nm-reach">
      <span class="ag-nm-reach-label">${t('netmatch.reach_label')}</span>
      <div class="ag-nm-side-toggle" role="group" aria-label=${t('netmatch.reach_label')}>
        <button type="button" class="ag-nm-side-btn"
          aria-pressed=${reach === 'both' ? 'true' : 'false'}
          disabled=${busy}
          onClick=${() => reach !== 'both' && onChange('both')}>${t('netmatch.reach_both')}</button>
        <button type="button" class="ag-nm-side-btn"
          aria-pressed=${reach === 'inside' ? 'true' : 'false'}
          disabled=${busy}
          onClick=${() => reach !== 'inside' && onChange('inside')}>${t('netmatch.reach_inside')}</button>
      </div>
    </div>`;
}

/** Collapsed searchable background memory (inferred pack.v1 readings) inside the panel. */
function BackgroundMemory({ readings }) {
  const [query, setQuery] = useState('');
  const [selectedKind, setSelectedKind] = useState('all');

  const kinds = useMemo(() => {
    const present = new Set((readings || []).map((r) => r.kind));
    const ordered = READING_KINDS.filter((k) => present.has(k));
    for (const k of present) {
      if (!ordered.includes(k)) ordered.push(k);
    }
    return ordered;
  }, [readings]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (readings || []).filter((r) => {
      if (selectedKind !== 'all' && r.kind !== selectedKind) return false;
      if (!q) return true;
      return r.text.toLowerCase().includes(q) || readingKindName(r.kind).toLowerCase().includes(q);
    });
  }, [readings, query, selectedKind]);

  if (!readings?.length) return null;

  return html`
    <${Disclosure} kind="details" summary=${t('netmatch.readings_title', { n: readings.length })}>
      <p class="rf-ui-help">${t('netmatch.readings_help')}</p>
      <div class="ag-nm-memory-controls">
        <input type="search" class="rf-ui-input ag-nm-memory-filter"
          aria-label=${t('netmatch.readings_filter_label')}
          placeholder=${t('netmatch.readings_filter_placeholder')}
          value=${query}
          onInput=${(e) => setQuery(e.currentTarget.value)} />
        ${
          kinds.length > 0 &&
          html`
          <div class="ag-nm-chips" role="group" aria-label=${t('netmatch.readings_kind_filter')}>
            <button type="button" class="ag-nm-chip" aria-pressed=${selectedKind === 'all' ? 'true' : 'false'}
              onClick=${() => setSelectedKind('all')}>${t('netmatch.readings_all')}</button>
            ${kinds.map(
              (kind) => html`
              <button type="button" key=${kind} class="ag-nm-chip"
                aria-pressed=${selectedKind === kind ? 'true' : 'false'}
                onClick=${() => setSelectedKind(kind)}>${readingKindName(kind)}</button>`,
            )}
          </div>`
        }
      </div>
      ${
        filtered.length > 0
          ? html`
          <ul class="ag-nm-readings">
            ${filtered.map(
              (r, i) => html`
              <li key=${`${r.kind}-${i}-${r.text}`}>
                <span class="ag-nm-tag ag-nm-tag--reading">${readingKindName(r.kind)}</span>
                <span class="ag-nm-reading-text">${r.text}</span>
              </li>`,
            )}
          </ul>`
          : html`<p class="rf-ui-help">${t('netmatch.readings_empty_filter')}</p>`
      }
    <//>`;
}

/** Rarely changed settings: weekly cap, check now, turn off. */
function WeeklyCap({ value, consent }) {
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

/**
 * One unified "What Anagram matches on" experience for both pre-start and active
 * matching: scope strip + ambient toggle, single Offer/Need table + inline
 * composer, inline Approve changes bar when unapproved, and collapsed
 * searchable background memory inside the same panel.
 */
function MatchingPanel({ s }) {
  const consent = useResource(CONSENT);
  const serverDraftKey = JSON.stringify(normalizeDraft(s.draft));
  const [lines, setLines] = useState(() => normalizeDraft(s.draft));
  const [dirty, setDirty] = useState(false);
  const [side, setSide] = useState('offers');
  const [text, setText] = useState('');
  const [wantAmbient, setWantAmbient] = useState(() => s.mode === 'ambient' && Boolean(s.can_ambient));
  const [pendingAmbient, setPendingAmbient] = useState(false);
  const [ambientBusy, setAmbientBusy] = useState(false);
  const [scopeBusy, setScopeBusy] = useState(false);
  const [draftBusy, setDraftBusy] = useState(false);
  const [busyRow, setBusyRow] = useState('');
  const [error, setError] = useState('');
  const lastServerKey = useRef(serverDraftKey);
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;

  useEffect(() => {
    if (serverDraftKey !== lastServerKey.current) {
      lastServerKey.current = serverDraftKey;
      if (!dirtyRef.current) {
        setLines(normalizeDraft(s.draft));
        setDirty(false);
      }
    }
  }, [serverDraftKey, s.draft]);

  const isAmbient = s.mode === 'ambient';
  const reach = s.default_scope === 'inside' ? 'inside' : 'both';
  const showToggle = Boolean(s.can_ambient) || isAmbient;
  const c = consent.data.value;
  const cleanedLines = normalizeDraft(lines);
  const ready = lineCount(cleanedLines) > 0;

  const rows = [
    ...(lines.offers || []).map((l, index) => ({ side: 'offers', tag: 'offer', index, text: l.text })),
    ...(lines.wants || []).map((l, index) => ({ side: 'wants', tag: 'want', index, text: l.text })),
  ];

  const persistDraft = async (next) => {
    const clean = normalizeDraft(next);
    if (!lineCount(clean)) return;
    setError('');
    try {
      await call('PUT', '/api/enclave/draft', clean);
      setDirty(false);
    } catch (err) {
      setError(err.message);
    }
  };

  const editRow = (rowSide, idx, value) => {
    const next = {
      ...lines,
      [rowSide]: lines[rowSide].map((l, j) => (j === idx ? { ...l, text: value } : l)),
    };
    setLines(next);
    setDirty(true);
  };

  const commitRow = () => {
    if (s.on && dirty && ready) persistDraft(lines);
  };

  const removeRow = async (row) => {
    if (s.on && isAmbient) {
      setBusyRow(`${row.side}-${row.index}`);
      setError('');
      try {
        await call('POST', '/api/enclave/draft/archive-line', { text: row.text });
        announce(t('netmatch.ambient_removed'));
      } catch (err) {
        setError(err.message);
      } finally {
        setBusyRow('');
      }
      return;
    }
    const next = {
      ...lines,
      [row.side]: lines[row.side].filter((_, j) => j !== row.index),
    };
    setLines(next);
    if (s.on && lineCount(normalizeDraft(next)) > 0) {
      await persistDraft(next);
    } else {
      setDirty(true);
    }
  };

  const canAdd = text.trim().length > 0 && (lines[side] || []).length < 10;

  const submitAdd = async (e) => {
    e.preventDefault();
    const cleaned = text.trim().slice(0, 140);
    if (!cleaned || (lines[side] || []).length >= 10) return;
    const next = { ...lines, [side]: [...(lines[side] || []), makeLine(cleaned, side, reach)] };
    setLines(next);
    setText('');
    if (s.on) {
      await persistDraft(next);
    } else {
      setDirty(true);
    }
  };

  const onChangeScope = async (nextScope) => {
    setScopeBusy(true);
    setError('');
    try {
      if (dirty) {
        setLines((prev) => ({
          offers: (prev.offers || []).map((l) => ({ ...l, scope: nextScope })),
          wants: (prev.wants || []).map((l) => ({ ...l, scope: nextScope })),
        }));
      }
      await call('PUT', '/api/enclave/scope', { scope: nextScope });
      announce(t(nextScope === 'inside' ? 'netmatch.reach_changed_inside' : 'netmatch.reach_changed_both'));
    } catch (err) {
      setError(err.message);
    } finally {
      setScopeBusy(false);
    }
  };

  const onAmbientToggle = async (checked) => {
    setError('');
    if (!s.on) {
      setWantAmbient(checked);
      return;
    }
    if (!checked) {
      if (pendingAmbient) {
        setPendingAmbient(false);
        return;
      }
      setAmbientBusy(true);
      try {
        await call('POST', '/api/enclave/mode/manual');
        announce(t('netmatch.switched_manual'));
      } catch (err) {
        setError(err.message);
      } finally {
        setAmbientBusy(false);
      }
      return;
    }
    setPendingAmbient(true);
  };

  const confirmAmbient = async () => {
    if (dirty && ready) await mutate('PUT', '/api/enclave/draft', cleanedLines);
    await call('POST', '/api/enclave/approve', {
      statement_hash: c.statement_hash,
      ambient: true,
    });
    setPendingAmbient(false);
    setDirty(false);
    announce(t('netmatch.ambient_enabled'));
  };

  const approveChanges = async () => {
    if (dirty && ready) await mutate('PUT', '/api/enclave/draft', cleanedLines);
    await call('POST', '/api/enclave/approve', {
      statement_hash: c.statement_hash,
      ambient: isAmbient,
    });
    setDirty(false);
    announce(t('netmatch.changed'));
  };

  const startMatching = async () => {
    try {
      await mutate('PUT', '/api/enclave/draft', cleanedLines);
      await mutate('POST', '/api/enclave/approve', {
        statement_hash: c.statement_hash,
        ambient: Boolean(s.can_ambient && wantAmbient),
      });
      await call('POST', '/api/enclave/on', { on: true });
    } catch (err) {
      await invalidate([STATE, CONSENT]);
      throw err;
    }
    setDirty(false);
    announce(t('netmatch.started'));
  };

  const draftFromWork = async () => {
    setDraftBusy(true);
    setError('');
    try {
      const out = await call('POST', '/api/enclave/draft');
      setLines(normalizeDraft(out.draft));
      setDirty(false);
    } catch (err) {
      setError(err.message);
    } finally {
      setDraftBusy(false);
    }
  };

  const ambientChecked = s.on ? isAmbient || pendingAmbient : wantAmbient;
  const needsApproval = s.on && (!s.draft_approved || dirty) && !pendingAmbient;
  const persona = s.persona || store.overview.value?.persona || 'researcher';
  const showAmbientNudge =
    showToggle && !ambientChecked && (persona === 'program_director' || persona === 'field_strategist');
  const showPersonaStale = Boolean(s.persona_draft_stale) && !isAmbient && Boolean(s.can_ambient);
  const statusKey =
    reach === 'inside'
      ? isAmbient
        ? 'netmatch.ambient_on_status_inside'
        : 'netmatch.on_status_inside'
      : isAmbient
        ? 'netmatch.ambient_on_status'
        : 'netmatch.on_status';

  const basicLink = html`<a class="ag-nm-scope-link"
    href=${href('account', {}, { section: 'models-title' })}>${t('netmatch.basic_mode_link')}</a>`;

  return html`
    <${Section} title=${t('netmatch.panel_title')}>
      ${s.reapproval_needed && html`<${StatusLine} state="pending" text=${t('netmatch.reapproval_needed')} />`}
      ${s.on && html`<${StatusLine} state="active" text=${t(statusKey)} />`}
      ${
        showPersonaStale &&
        html`
        <div class="ag-nm-stale-banner" role="status">
          <p class="ag-nm-stale-text">${t('netmatch.persona_draft_stale')}</p>
          ${
            s.can_ambient &&
            html`
            <${Button} kind="secondary" disabled=${draftBusy} onClick=${draftFromWork}>
              ${t(draftBusy ? 'netmatch.drafting' : 'netmatch.persona_refresh_draft')}
            <//>`
          }
        </div>`
      }
      <${ScopeStrip}
        scope=${s.scope_summary}
        showToggle=${showToggle}
        ambientChecked=${ambientChecked}
        ambientBusy=${ambientBusy}
        onToggle=${onAmbientToggle}
        showRefresh=${!s.on}
        refreshBusy=${draftBusy}
        onRefresh=${draftFromWork} />
      ${showAmbientNudge && html`<p class="rf-ui-help ag-nm-ambient-nudge">${t('netmatch.ambient_nudge_shifting')}</p>`}
      ${
        s.draft_mode === 'basic' &&
        html`
        <p class="rf-ui-help ag-nm-basic-note">
          ${tx('netmatch.basic_mode_note', { link: basicLink })}
        </p>`
      }
      <${MatchingReach} value=${reach} busy=${scopeBusy} onChange=${onChangeScope} />
      ${
        pendingAmbient &&
        html`
        <div class="ag-nm-approve-bar">
          ${c && html`<${Pledge} c=${c} />`}
          <div class="rf-ui-actions">
            <${ActionButton} label=${t('netmatch.ambient_confirm')} busyLabel=${t('netmatch.approving')}
              run=${confirmAmbient} errorTo=${setError} disabled=${!c || !ready} />
            <${Button} kind="quiet" onClick=${() => setPendingAmbient(false)}>${t('netmatch.ambient_cancel')}<//>
          </div>
        </div>`
      }
      ${
        rows.length > 0 &&
        html`
        <ul class="ag-nm-table">
          ${rows.map(
            (row, idx) => html`
            <li class="ag-nm-row" key=${`${row.side}-${row.index}`}>
              <${SideTag} side=${row.tag} />
              <textarea rows="1" class="ag-nm-inline-input" maxLength=${140}
                aria-label=${t('netmatch.line', { n: idx + 1 })}
                value=${row.text}
                onInput=${(e) => editRow(row.side, row.index, e.currentTarget.value)}
                onBlur=${commitRow}
                onKeyDown=${(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    e.currentTarget.blur();
                  }
                }}></textarea>
              <${TrashButton} label=${t('netmatch.remove_line_name', { n: idx + 1 })}
                disabled=${busyRow === `${row.side}-${row.index}`}
                onClick=${() => removeRow(row)} />
            </li>`,
          )}
        </ul>`
      }
      <form class="ag-nm-composer" onSubmit=${submitAdd}>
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
      </form>
      ${
        needsApproval &&
        html`
        <div class="ag-nm-approve-bar">
          <${StatusLine} state="pending" text=${t('netmatch.draft_not_approved')} />
          ${c && html`<${Pledge} c=${c} />`}
          <div class="rf-ui-actions">
            <${ActionButton} label=${t('netmatch.approve_new')} busyLabel=${t('netmatch.approving')}
              run=${approveChanges} errorTo=${setError} disabled=${!c || !ready} />
          </div>
        </div>`
      }
      <${BackgroundMemory} readings=${s.readings} />
      ${
        s.on &&
        html`
        <${Disclosure} kind="add" summary=${t('netmatch.settings')}>
          <${WeeklyCap} value=${s.weekly_cap} consent=${consent} />
          <div class="rf-ui-actions">
            <${ActionButton} kind="secondary" label=${t('netmatch.run')} busyLabel=${t('netmatch.running')}
              run=${() => call('POST', '/api/enclave/run')} errorTo=${setError} />
          </div>
          <${Switch} id="nm-on" label=${t('netmatch.on')} checked=${s.on}
            onChange=${(on) => call('POST', '/api/enclave/on', { on }).catch((e) => setError(e.message))} />
          <p class="rf-ui-help">${t('netmatch.off_help')}</p>
        <//>`
      }
      <${ErrorLine} text=${error} />
    <//>
    ${
      !s.on &&
      html`
      <${Section} title=${t('netmatch.consent_title')}>
        <div class="rf-task-panel ag-nm-pledge">
          ${c && html`<${Pledge} c=${c} />`}
          <${ErrorLine} text=${consent.error.value ? consent.error.value.message : ''} />
          <div class="rf-ui-actions">
            <${ActionButton} label=${t('netmatch.start')} busyLabel=${t('netmatch.starting')}
              run=${startMatching} errorTo=${setError} disabled=${!c || !ready} />
          </div>
        </div>
      <//>`
    }`;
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

function Proposal({ item, excluded }) {
  const [forgotten, setForgotten] = useState(() => new Set());
  const [busyText, setBusyText] = useState('');
  const [forgetError, setForgetError] = useState('');
  const out = item.next_checkpoint && fmtTime(item.next_checkpoint);
  const chosen = item.choice !== 'unset' && item.choice !== 'sent';
  const excludedSet = useMemo(() => new Set(excluded || []), [excluded]);
  const matched = item.reason_items?.length
    ? item.reason_items
    : (item.reasons || []).map((text) => ({ side: 'other', text, sources: [] }));

  const forget = async (text) => {
    setBusyText(text);
    setForgetError('');
    try {
      await call('POST', '/api/enclave/draft/archive-line', { text });
      setForgotten((prev) => new Set([...prev, text]));
      announce(t('netmatch.reason_forgotten'));
    } catch (err) {
      setForgetError(err.message);
    } finally {
      setBusyText('');
    }
  };

  return html`
    <${Card} title=${t('netmatch.proposal', { type: typeName(item.type) })} meta=${t('netmatch.until', { date: fmtTime(item.answer_by) })}>
      <p class="rf-ui-help">${t('netmatch.reasons')}</p>
      <ul class="ag-nm-reasons">
        ${matched.map((m, idx) => {
          const isForgotten = forgotten.has(m.text) || excludedSet.has(m.text);
          return html`
          <li key=${`${m.side}-${idx}`} class="ag-nm-reason-row">
            <${SideTag} side=${m.side} />
            <div class="ag-nm-reason-body">
              <span class="ag-nm-reason-text">${m.text}</span>
              ${
                m.sources?.length > 0 &&
                html`
                <div class="ag-nm-sources" aria-label=${t('netmatch.reason_sources')}>
                  ${m.sources.map(
                    (src) => html`
                    <a key=${src.ref} class="ag-nm-source-chip" href=${href('item', { id: src.ref })}
                      title=${src.source_label ? `${src.title} (${src.source_label})` : src.title}>
                      <span class="ag-nm-source-title">${src.title}</span>
                      ${src.source_label && html`<span class="ag-nm-source-origin">${src.source_label}</span>`}
                    </a>`,
                  )}
                </div>`
              }
            </div>
            ${
              isForgotten
                ? html`<span class="ag-nm-forgotten">${t('netmatch.reason_forgotten_tag')}</span>`
                : html`<${TrashButton} label=${t('netmatch.forget_reason', { text: m.text })}
                    disabled=${busyText === m.text} onClick=${() => forget(m.text)} />`
            }
          </li>`;
        })}
      </ul>
      <${ErrorLine} text=${forgetError} />
      ${
        item.choice === 'sent'
          ? html`<p>${t('netmatch.sent')}</p>`
          : html`
          ${
            chosen
              ? html`<${StatusLine} state="pending" text=${t(`netmatch.chose_${item.choice}`, { date: out || '' })} />`
              : html`<p class="rf-ui-help">${t('netmatch.unset')}</p>`
          }
          <${Answer} item=${item} />`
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

function Item({ item, excluded }) {
  if (item.kind === 'reveal') return html`<${Reveal} item=${item} />`;
  if (item.kind === 'proposal') return html`<${Proposal} item=${item} excluded=${excluded} />`;
  return html`<${Card} title=${t('netmatch.ended')} />`;
}

// ------------------------------------------------------------ screen

function View() {
  const state = useResource(STATE, { topics: ['enclave.changed', 'overview.changed'] });
  const markedRef = useRef('');
  const revealKey = (state.data.value?.cards || [])
    .filter((c) => c.kind === 'reveal')
    .map((c) => c.id || '')
    .sort()
    .join(',');
  useEffect(() => {
    if (!revealKey || revealKey === markedRef.current) return;
    markedRef.current = revealKey;
    mutate('POST', '/api/enclave/reveals/seen', {}, { invalidate: [SUMMARY] }).catch(() => {});
  }, [revealKey]);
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
              ${[...met, ...open].map((c) => html`<${Item} key=${c.id || c.kind} item=${c} excluded=${s.excluded_lines} />`)}
              ${
                sent.length > 0 &&
                html`
                <${Disclosure} kind="details" summary=${t('netmatch.sent_count', { n: sent.length })}>
                  ${sent.map((c) => html`<${Item} key=${c.id} item=${c} excluded=${s.excluded_lines} />`)}
                <//>`
              }
            <//>`
          }
          <${MatchingPanel} s=${s} />
          ${s.on && !cards.length && html`<p class="rf-ui-help">${t('netmatch.no_cards')}</p>`}`;
      }}
    <//>`;
}

export const screen = { id: 'netmatch', path: '/network-matching', nav: { group: 'main', order: 45 }, View };
