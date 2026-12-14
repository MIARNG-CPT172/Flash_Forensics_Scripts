// =====================================================================
// Flash Forensics - modern UI shell (index-modern.html)
// Runs after the dashboard script. It does not re-implement any feature:
// it moves the existing elements (tabs, host list, compare controls,
// playbook links) into a new layout and wraps a few dashboard functions
// to keep the new pieces (host switcher, category counts) up to date.
// =====================================================================
(function () {
    'use strict';

    const NAV_GROUPS = [
        { label: 'Overview', tabs: ['SystemInfo', 'Timeline', 'ProcessTree', 'FlaggedItems', 'SearchResults'] },
        { label: 'Execution & Persistence', tabs: ['Processes', 'Services', 'ScheduledTasks', 'StartupFiles', 'SystemPersistence', 'ExecutionEvidence', 'Drivers'] },
        { label: 'Network', tabs: ['NetworkConnections', 'DNSCache', 'SMBSessions', 'RDPConnections', 'FirewallRules'] },
        { label: 'Accounts', tabs: ['Users', 'LoggedinUsers'] },
        { label: 'Logs & Security', tabs: ['EventLogs', 'DefenderSecurity'] },
        { label: 'System', tabs: ['InstalledSoftware', 'RecycleBin', 'DockerContainers'] }
    ];
    // Data keys behind each tab when they differ from the tab name.
    const TAB_KEYS = {
        Users: ['LocalUsers', 'PrivilegedAccess'],
        NetworkConnections: ['NetworkConnections', 'ArpTable'],
        SMBSessions: ['SMBSessions', 'SMBShares']
    };
    const NO_COUNT = { Timeline: 1, ProcessTree: 1, FlaggedItems: 1, SearchResults: 1 };

    const $ = (sel, root) => (root || document).querySelector(sel);
    const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
    const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

    // ------------------------------------------------------------ layout
    function buildSidebar() {
        const sidebar = $('#sidebar');
        const brand = $('.brand', sidebar);
        const sections = Array.from(sidebar.children).filter(c => c !== brand && c.id !== 'computerList');
        const playbooks = sections.find(s => s.querySelector('a[onclick*="openPlaybook"]'));
        const compare = sections.find(s => s.querySelector('#compareModeToggle'));
        const hostList = $('#computerList');

        // Host switcher: a button showing the current host, with the host list in a popover.
        const switcher = el('div', 'm-host-switcher');
        switcher.innerHTML = `
            <button type="button" class="m-host-btn" aria-haspopup="listbox" aria-expanded="false">
                <span class="m-host-icon">--</span>
                <span class="m-host-text"><span class="m-host-name">Select a host</span><span class="m-host-sub"></span></span>
                <span class="m-caret">&#9662;</span>
            </button>
            <div class="m-host-pop" role="listbox">
                <input type="text" class="m-host-filter" placeholder="Filter hosts..." aria-label="Filter hosts">
                <div class="m-host-count"></div>
            </div>`;
        const pop = $('.m-host-pop', switcher);
        pop.appendChild(hostList);
        if (compare) { compare.classList.add('m-compare'); pop.appendChild(compare); }

        const btn = $('.m-host-btn', switcher);
        const filter = $('.m-host-filter', switcher);
        const setOpen = open => {
            switcher.classList.toggle('open', open);
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
            if (open) { filter.value = ''; applyHostFilter(''); setTimeout(() => filter.focus(), 0); }
        };
        btn.addEventListener('click', e => { e.stopPropagation(); setOpen(!switcher.classList.contains('open')); });
        pop.addEventListener('click', e => e.stopPropagation());
        document.addEventListener('click', () => setOpen(false));
        document.addEventListener('keydown', e => { if (e.key === 'Escape') setOpen(false); });
        filter.addEventListener('input', () => applyHostFilter(filter.value));
        filter.addEventListener('keydown', e => {
            if (e.key !== 'Enter') return;
            const first = Array.from(hostList.children).find(li => li.style.display !== 'none');
            if (first && !window.isCompareMode) { first.click(); setOpen(false); }
        });
        // Picking a host (not in Compare mode) closes the popover.
        hostList.addEventListener('click', () => { if (!window.isCompareMode) setOpen(false); });

        // Category navigation: the classic tabs, regrouped.
        const nav = el('nav', 'm-nav');
        nav.setAttribute('aria-label', 'Artifact categories');
        const tabs = {};
        document.querySelectorAll('#tabs .tab').forEach(t => { tabs[t.dataset.tab] = t; });
        NAV_GROUPS.forEach(g => {
            const present = g.tabs.filter(id => tabs[id]);
            if (!present.length) return;
            nav.appendChild(el('div', 'm-nav-label', esc(g.label)));
            present.forEach(id => {
                const t = tabs[id];
                t.removeAttribute('style');
                if (id === 'SearchResults') t.style.display = 'none';   // shown by the dashboard when a search runs
                t.appendChild(el('span', 'm-count'));
                nav.appendChild(t);
                delete tabs[id];
            });
        });
        // Any tab not listed above (added later to the dashboard) still gets a home.
        const rest = Object.keys(tabs);
        if (rest.length) {
            nav.appendChild(el('div', 'm-nav-label', 'More'));
            rest.forEach(id => { tabs[id].appendChild(el('span', 'm-count')); nav.appendChild(tabs[id]); });
        }

        const footer = el('div', 'm-sidebar-footer');
        if (playbooks) {
            const d = el('details');
            d.innerHTML = '<summary>&#128214; Playbooks</summary>';
            const body = el('div');
            body.appendChild(playbooks);
            d.appendChild(body);
            footer.appendChild(d);
        }
        const classic = el('a', 'm-classic-link', '&#8617; Classic UI');
        classic.href = 'index.html' + location.search;
        classic.title = 'Open the original dashboard layout (same data)';
        footer.appendChild(classic);

        brand.insertAdjacentElement('afterend', switcher);
        switcher.insertAdjacentElement('afterend', nav);
        sidebar.appendChild(footer);
    }

    function buildHeader() {
        const search = $('#searchInput');
        if (search) {
            const wrap = el('span', 'm-search-wrap');
            search.parentNode.insertBefore(wrap, search);
            wrap.appendChild(search);
            wrap.appendChild(el('span', 'm-kbd', '/'));
            search.placeholder = 'Search everything...';
        }
        const mass = $('#massFilterInput');
        if (mass) mass.placeholder = 'Filter this view...';

        const columns = $('#columnsBtn');
        if (columns) {
            const f = el('button', '', '&#9776; Filters');
            f.id = 'mFiltersBtn';
            f.type = 'button';
            f.title = 'Show or hide the per-column filter boxes';
            f.addEventListener('click', () => setFilters(!document.body.classList.contains('m-filters')));
            columns.parentNode.insertBefore(f, columns);
        }

        // "/" jumps to global search (like most web apps), unless already typing somewhere.
        document.addEventListener('keydown', e => {
            if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
            const t = e.target;
            if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
            e.preventDefault();
            if (search) { search.focus(); search.select(); }
        });
    }

    function setFilters(on) {
        document.body.classList.toggle('m-filters', on);
        const b = $('#mFiltersBtn');
        if (b) b.classList.toggle('on', on);
        try { localStorage.setItem('ffsModernFilters', on ? 'true' : 'false'); } catch (e) {}
    }

    // ------------------------------------------------------------ live parts
    function applyHostFilter(q) {
        q = String(q || '').trim().toLowerCase();
        const items = Array.from(document.querySelectorAll('#computerList .computer-item'));
        let shown = 0;
        items.forEach(li => {
            const hit = !q || li.textContent.toLowerCase().includes(q);
            li.style.display = hit ? '' : 'none';
            if (hit) shown++;
        });
        const c = $('.m-host-count');
        if (c) c.textContent = q ? `${shown} of ${items.length} hosts` : `${items.length} host${items.length === 1 ? '' : 's'}`;
    }

    function osOf(name) { return (window.hostOSMap && window.hostOSMap[name]) || ''; }

    function decorateHostList() {
        document.querySelectorAll('#computerList .computer-item').forEach(li => {
            if (li.querySelector('.m-os')) return;
            const name = (li.textContent || '').trim();
            const os = osOf(name);
            if (os) li.appendChild(el('span', 'm-os', os === 'Linux' ? 'LNX' : 'WIN'));
        });
        const f = $('.m-host-filter');
        applyHostFilter(f ? f.value : '');
    }

    function updateHostButton() {
        const nameEl = $('.m-host-name'), subEl = $('.m-host-sub'), icon = $('.m-host-icon');
        if (!nameEl) return;
        if (window.isCompareMode) {
            const n = window.selectedHosts ? window.selectedHosts.size : 0;
            nameEl.textContent = 'Compare mode';
            subEl.textContent = `${n} host${n === 1 ? '' : 's'} selected`;
            icon.textContent = '≡';
            return;
        }
        const name = typeof selectedHostname !== 'undefined' ? selectedHostname : null;
        if (!name) { nameEl.textContent = 'Select a host'; subEl.textContent = ''; icon.textContent = '--'; return; }
        const runs = (typeof groupedSystems !== 'undefined' && groupedSystems[name]) || [];
        const os = osOf(name);
        nameEl.textContent = name;
        subEl.textContent = `${os || 'Host'} · ${runs.length} collection${runs.length === 1 ? '' : 's'}`;
        icon.textContent = os === 'Linux' ? 'LNX' : (os ? 'WIN' : '?');
    }

    function countFor(ds, tab) {
        let n = 0;
        (TAB_KEYS[tab] || [tab]).forEach(k => {
            const v = ds[k];
            if (Array.isArray(v)) n += v.length;
            else if (v && typeof v === 'object') n += 1;
        });
        return n;
    }

    // Row counts per category for the dataset on screen (blank until its data file is loaded).
    function updateCounts() {
        const ds = (typeof currentComputer !== 'undefined') ? currentComputer : null;
        const ready = ds && !window.isCompareMode && !window.isDiffMode && (typeof ffsIsLoaded !== 'function' || ffsIsLoaded(ds));
        document.querySelectorAll('.m-nav .tab').forEach(t => {
            const c = t.querySelector('.m-count');
            if (!c) return;
            const id = t.dataset.tab;
            if (!ready || NO_COUNT[id]) { c.textContent = ''; t.classList.remove('m-empty'); return; }
            const n = countFor(ds, id);
            c.textContent = n.toLocaleString();
            t.classList.toggle('m-empty', n === 0);
        });
    }

    // Collection-context banner: keep the first line, put warnings behind a toggle.
    // The dashboard redraws the banner on every view change; the open state is kept here.
    let bannerOpen = false;
    function compactBanner() {
        const b = $('#privBanner');
        if (!b || b.style.display === 'none') return;
        const extra = b.querySelectorAll(':scope > div').length;
        if (!extra) return;
        const label = () => bannerOpen ? 'hide &#9652;' : `${extra} note${extra === 1 ? '' : 's'} &#9662;`;
        b.classList.toggle('m-open', bannerOpen);
        const t = el('button', 'm-banner-toggle', label());
        t.type = 'button';
        t.addEventListener('click', () => {
            bannerOpen = !bannerOpen;
            b.classList.toggle('m-open', bannerOpen);
            t.innerHTML = label();
        });
        const firstDiv = b.querySelector(':scope > div');
        b.insertBefore(t, firstDiv);
    }

    // After each table render: widen time columns so dates do not wrap (header cells only,
    // so this stays cheap however many rows are on screen).
    const TIME_COL = /time|date|lastrun|lastwrite|created|modified|installed|logon/i;
    function markColumns() {
        document.querySelectorAll('#tableContainer th:not(.m-seen)').forEach(th => {
            th.classList.add('m-seen');
            const h = th.querySelector('.sortable-header');
            if (h && TIME_COL.test(h.textContent)) th.classList.add('m-time');
        });
    }
    function watchTable() {
        const c = $('#tableContainer');
        if (!c || typeof MutationObserver === 'undefined') return;
        let queued = false;
        new MutationObserver(() => {
            if (queued) return;
            queued = true;
            requestAnimationFrame(() => { queued = false; markColumns(); });
        }).observe(c, { childList: true });
    }

    function refresh() { updateHostButton(); decorateHostList(); updateCounts(); }

    // Wrap a global dashboard function so `after` runs once it returns. Function
    // declarations are properties of window, so inline handlers and internal calls
    // both go through the wrapper.
    function after(name, fn) {
        const orig = window[name];
        if (typeof orig !== 'function') return;
        window[name] = function () { const r = orig.apply(this, arguments); try { fn.apply(this, arguments); } catch (e) { console.warn('[FFS modern]', name, e); } return r; };
    }

    // ------------------------------------------------------------ start
    function start() {
        document.body.classList.add('ui-modern');
        buildSidebar();
        buildHeader();

        let filtersOn = false;
        try { filtersOn = localStorage.getItem('ffsModernFilters') === 'true'; } catch (e) {}
        setFilters(filtersOn);

        after('renderComputerList', () => { decorateHostList(); updateHostButton(); });
        after('selectHostname', refresh);
        after('selectDataset', refresh);
        after('switchTab', updateCounts);
        after('toggleCompareMode', refresh);
        after('toggleHostSelection', updateHostButton);
        after('selectAllOS', updateHostButton);
        after('toggleDiffMode', updateCounts);
        after('ffsPrepareDataset', () => setTimeout(updateCounts, 0));
        after('renderPrivBanner', compactBanner);
        // A column filter in use keeps the filter row visible.
        after('setColumnFilter', () => {
            if (typeof columnFilters !== 'undefined' && Object.keys(columnFilters).length) setFilters(true);
        });

        watchTable();
        refresh();
        compactBanner();
        markColumns();
    }

    start();
})();
