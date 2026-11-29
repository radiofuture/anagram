// Shown when the server refuses the cookie (401). It has no route. The one
// next step opens the app via its URL scheme, which opens a new window.
import { html, useEffect } from '../core/html.js';
import { t } from '../core/copy.js';
import { FourFrames } from '../components/index.js';

function View() {
  useEffect(() => {
    document.title = t('common.doc_title', { title: t('launch.title') });
  }, []);
  return html`
    <div class="ag-alone-brand">
      <${FourFrames} class="ag-mark" />
      <span class="ag-brand-name">${t('common.product')}</span>
    </div>
    <section class="ag-proof" aria-labelledby="launch-title">
      <h1 id="launch-title" class="ag-title">${t('launch.title')}</h1>
      <p class="ag-lead">${t('launch.text')}</p>
      <div class="rf-ui-actions">
        <a class="rf-ui-button" href="anagram://open">${t('launch.open')}</a>
      </div>
      <p class="rf-ui-help">${t('launch.cli_hint')}</p>
    </section>`;
}

export const screen = { id: 'launch', View };
