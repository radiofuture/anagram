// What leaves this computer: each data flow, grouped by local, active, and
// optional (GET /api/flows). Local and active flows show inline with distinct
// summaries; optional flows fold cleanly behind disclosures so the page stays
// scannable while remaining complete for ethics boards and data offices.
import { html } from '../core/html.js';
import { t } from '../core/copy.js';
import { useResource } from '../core/resource.js';
import { Disclosure, Facts, Screen, Section } from '../components/index.js';

const GROUPS = ['local', 'active', 'optional'];

function firstSentence(text) {
  if (!text) return '';
  const cut = text.indexOf('. ');
  return cut > 0 && cut < 90 ? text.slice(0, cut) : text.length > 90 ? `${text.slice(0, 87)}…` : text;
}

function flowHeading(f, group) {
  if (group === 'local') return firstSentence(f.what);
  return f.to;
}

function FlowCard({ f, group }) {
  const rows = [
    [t('privacy.what'), f.what],
    [t('privacy.when'), f.when],
    [t('privacy.can_see'), f.can_see],
  ];
  if (group === 'optional') {
    return html`
      <li class="ag-flow ag-flow--optional" key=${f.id}>
        <${Disclosure} kind="more" summary=${f.to}>
          <${Facts} rows=${rows} />
        <//>
      </li>`;
  }
  const heading = flowHeading(f, group);
  const displayRows = group === 'local' && heading === f.what ? rows.slice(1) : rows;
  return html`
    <li class=${`ag-flow ag-flow--${group}`} key=${f.id}>
      <h3 class="ag-flow-title">${heading}</h3>
      <${Facts} rows=${displayRows} />
    </li>`;
}

function FlowGroup({ group, items }) {
  if (!items.length) return null;
  return html`
    <${Section} id=${`flows-${group}`} title=${t(`privacy.group_${group}`)}>
      <ol class="ag-flows" aria-label=${t('privacy.list')}>
        ${items.map((f) => html`<${FlowCard} key=${f.id} f=${f} group=${group} />`)}
      </ol>
    <//>`;
}

function View() {
  const flows = useResource('/api/flows', {
    topics: [['models', 'state'].join('.'), ['assistant', 'changed'].join('.'), 'enclave.changed', 'source'],
  });
  return html`
    <${Screen} title=${t('privacy.title')} lead=${t('privacy.lead')} resources=${[flows]}>
      ${() => {
        const all = flows.data.value;
        return html`
          ${GROUPS.map((g) => html`<${FlowGroup} key=${g} group=${g} items=${all.filter((f) => (f.group || 'optional') === g)} />`)}`;
      }}
    <//>`;
}

export const screen = { id: 'privacy', path: '/privacy', nav: { group: 'foot', order: 20 }, View };
