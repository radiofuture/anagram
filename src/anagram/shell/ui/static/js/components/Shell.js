// The frame of the product: the rail with the stable destinations, the work
// area, and the one sheet. Rail items never move. The lime edge moves from
// the old item to the new item (motion recipe T2).
import { html, useRef } from '../core/html.js';
import { t } from '../core/copy.js';
import { store } from '../core/store.js';
import { href, isCurrent, navItems, route, screenOf } from '../core/router.js';
import { retryNow } from '../core/events.js';
import { useSlideMark } from '../core/motion.js';
import { RadiofutureWordmark } from './Brand.js';
import { SheetHost, Sheet, openSheet } from './Sheet.js';

function Brand() {
  return html`
    <a class="ag-brand" href="#/" aria-label=${t('common.brand_home')}>
      <span class="ag-brand-name">${t('common.product')}</span>
    </a>`;
}

function NavItems({ items, className, current, onGo }) {
  void current;
  if (!items.length) return null;
  return html`
    <ul class=${className}>
      ${items.map(
        (s) => html`
        <li key=${s.id}>
          <a href=${href(s.id)} aria-current=${isCurrent(s.id) ? 'page' : undefined} onClick=${onGo}>${t(`${s.id}.nav`)}</a>
        </li>`,
      )}
    </ul>`;
}

function NavList({ group, current, onGo }) {
  const items = navItems(group);
  if (!items.length) return null;
  if (group === 'main') {
    const personal = items.filter((s) => s.nav.order < 30);
    const network = items.filter((s) => s.nav.order >= 30);
    return html`
      <${NavItems} items=${personal} className="ag-nav-list ag-nav-list--main" current=${current} onGo=${onGo} />
      <${NavItems} items=${network} className="ag-nav-list ag-nav-list--main ag-nav-list--divided" current=${current} onGo=${onGo} />`;
  }
  return html`<${NavItems} items=${items} className=${`ag-nav-list ag-nav-list--${group}`} current=${current} onGo=${onGo} />`;
}

// Below 760 px the rail is one row: the mark, the product name, and "Menu".
// The bar does not name the place: the title of the screen does that, and
// the menu marks the current item. The menu is the one sheet, with the same
// destinations in the same order.
function MenuView({ close, open }) {
  return html`
    <${Sheet} title=${t('common.menu_title')}>
      <nav class="ag-menu" aria-label=${t('common.nav_main')}>
        ${open && html`<${NavList} group="main" onGo=${() => close()} />`}
        ${open && html`<${NavList} group="foot" onGo=${() => close()} />`}
        ${
          !open &&
          html`
          <ul class="ag-nav-list ag-nav-list--foot">
            <li><a href=${href('privacy')} onClick=${() => close()}>${t('privacy.nav')}</a></li>
          </ul>`
        }
      </nav>
      <div class="rf-ui-actions">
        <button type="button" class="rf-ui-button rf-ui-button--secondary" onClick=${() => close()}>${t('common.close')}</button>
      </div>
    <//>`;
}

function PhoneBar({ open }) {
  return html`
    <div class="ag-phonebar">
      <button type="button" class="rf-ui-button rf-ui-button--secondary ag-menu-button"
        onClick=${() => openSheet(MenuView, { open })}>${t('common.menu')}</button>
    </div>`;
}

function Connection() {
  const notice = store.notice.value;
  if (!notice) return null;
  return html`
    <p class="ag-conn" role="status">
      <span>${t(notice === 'down' ? 'common.conn_down' : 'common.conn_retrying')}</span>
      ${
        notice === 'down' &&
        html`
        <button type="button" class="ag-link" onClick=${retryNow}>${t('common.try_again')}</button>`
      }
    </p>`;
}

export function Shell() {
  const ov = store.overview.value;
  const at = route.value;
  const screen = at ? screenOf(at.id) : null;
  const navRef = useRef(null);
  const markRef = useRef(null);
  useSlideMark(navRef, markRef, [at ? at.id : null, ov], { axis: 'rail' });
  const open = Boolean(ov?.joined && ov.setup_done);
  const View = screen ? screen.View : null;
  // The work area enters after boot and on screen changes (recipe T1).
  // With a title that moves from its row (T3, 'in'), the title stays out of
  // the entrance. Back into a list (T3, 'back') runs only the title move.
  const enter = at?.flight !== 'back' ? ' ag-m-enter' : '';
  const skip = (e) => {
    e.preventDefault();
    document.getElementById('main').focus();
  };
  return html`
    <a class="ag-skip" href="#main" onClick=${skip}>${t('common.skip')}</a>
    <div class="ag-shell">
      <header class="ag-rail">
        <div class="ag-rail-inner">
          <${Brand} />
          ${ov?.community && html`<p class="ag-community">${ov.community}</p>`}
          <nav class="ag-nav" aria-label=${t('common.nav_main')} ref=${navRef}>
            ${open && html`<${NavList} group="main" current=${at ? at.id : null} />`}
            ${open && html`<${NavList} group="foot" current=${at ? at.id : null} />`}
            ${
              !open &&
              html`
              <ul class="ag-nav-list ag-nav-list--foot">
                <li><a href=${href('privacy')} aria-current=${isCurrent('privacy') ? 'page' : undefined}>${t('privacy.nav')}</a></li>
              </ul>`
            }
            <span class="ag-nav-mark" aria-hidden="true" ref=${markRef}></span>
          </nav>
          <${PhoneBar} open=${open} />
          <${Connection} />
          <div class="ag-rail-brand" role="img" aria-label=${t('common.by_radiofuture')}>
            <${RadiofutureWordmark} class="ag-rf-wordmark" />
          </div>
        </div>
      </header>
      <main id="main" tabindex="-1">
        ${
          View &&
          html`
          <div class=${`ag-view${enter}`} data-flight=${(at.from && at.flight) || undefined} key=${`${at.id} ${JSON.stringify(at.params)}`}>
            <${View} params=${at.params} query=${at.query} />
          </div>`
        }
      </main>
    </div>
    <${SheetHost} />`;
}
