"use strict";
/*
 * EPUB reader — one continuous scroll through the whole book.
 *
 * Chapters are fetched lazily and appended in spine order as the reader
 * approaches the end of what is already loaded (IntersectionObserver on a
 * sentinel, plus one chapter of prefetch), so a very long book never has
 * to be rendered all at once — yet scrolling from chapter 1 to the last
 * chapter is one uninterrupted page, with a large banner marking each
 * chapter boundary (AO3-style).
 *
 * Resume position is stored server-side as {chapter, fraction} where
 * fraction is the offset through that chapter's scrollable height, so it
 * survives font-size / theme changes.  Bookmarks are a list of the same
 * kind of positions with a label.
 */
(function () {
    const CFG = window.__EPUB_CONFIG || {};
    const FILE_ID = CFG.fileId;
    const BOOK = CFG.book || { chapters: [] };
    const CHAPTERS = BOOK.chapters || [];
    const TOTAL = CHAPTERS.length;
    if (!FILE_ID || !TOTAL) return;

    const bookEl = document.getElementById('book');
    const sentinel = document.getElementById('chapterSentinel');
    const progressBar = document.getElementById('progressBar');
    const currentLabel = document.getElementById('currentChapterLabel');
    const prevBtn = document.getElementById('prevChapterBtn');
    const nextBtn = document.getElementById('nextChapterBtn');
    const drawer = document.getElementById('drawer');
    const overlay = document.getElementById('drawerOverlay');
    const tocList = document.getElementById('tocList');
    const bookmarkList = document.getElementById('bookmarkList');

    const prefs = CFG.prefs || {};
    let settings = Object.assign(
        { font_size: 18, line_height: 1.7, theme: 'dark', width: 'comfortable' },
        prefs.settings || {});
    let bookmarks = Array.isArray(prefs.bookmarks) ? prefs.bookmarks.slice() : [];
    let savedPosition = Object.assign({ chapter: 0, fraction: 0, heading: '' }, prefs.position || {});

    const loaded = new Map();      // chapter index -> <section> element
    const inflight = new Map();    // chapter index -> Promise
    let nextToLoad = 0;            // first chapter index not yet requested
    let currentChapter = 0;        // chapter nearest the top of the viewport
    let restoring = false;         // true while scrolling to a saved position
    let saveTimer = null;
    let settingsTimer = null;

    const chapterTitle = (i) => CHAPTERS[i] && CHAPTERS[i].title ? CHAPTERS[i].title : `Chapter ${i + 1}`;

    // ── persistence (debounced; keepalive on unload) ────────────────
    function persist(body, keepalive) {
        fetch(`/api/epub/${FILE_ID}/prefs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            keepalive: !!keepalive,
        }).catch(() => {});
    }
    function savePositionNow() {
        const pos = currentPosition();
        savedPosition = pos;
        persist({ position: pos });
    }
    function savePositionDebounced() {
        if (restoring) return;
        clearTimeout(saveTimer);
        saveTimer = setTimeout(savePositionNow, 800);
    }
    window.addEventListener('beforeunload', () => {
        if (!restoring) persist({ position: currentPosition() }, true);
    });

    // Position of the viewport top within the current chapter.
    function currentPosition() {
        const el = loaded.get(currentChapter);
        if (!el) return { chapter: currentChapter, fraction: 0, heading: '' };
        const top = el.offsetTop;
        const scrollable = Math.max(1, el.offsetHeight - window.innerHeight);
        const fraction = Math.min(1, Math.max(0, (window.scrollY - top) / scrollable));
        return { chapter: currentChapter, fraction, heading: nearestHeading(el) };
    }
    // Block-level elements that can carry a bookmark highlight, in
    // document order.  The ordinal index is stable across reloads
    // because chapter HTML is sanitized deterministically server-side.
    const BLOCK_SELECTOR = '.epub-chapter-body p, .epub-chapter-body h1, .epub-chapter-body h2, .epub-chapter-body h3, .epub-chapter-body h4, .epub-chapter-body h5, .epub-chapter-body h6, .epub-chapter-body blockquote, .epub-chapter-body li, .epub-chapter-body pre';
    function blockElements(sectionEl) {
        return sectionEl ? [...sectionEl.querySelectorAll(BLOCK_SELECTOR)] : [];
    }
    // The block of text whose centre is closest to the middle of the
    // screen — the one the reader is actually looking at.
    function middleBlock() {
        const section = loaded.get(currentChapter);
        if (!section) return null;
        const blocks = blockElements(section);
        if (!blocks.length) return null;
        const midY = window.scrollY + window.innerHeight / 2;
        let best = null, bestDist = Infinity;
        blocks.forEach((el, i) => {
            const rect = el.getBoundingClientRect();
            const centre = window.scrollY + rect.top + rect.height / 2;
            const dist = Math.abs(centre - midY);
            if (dist < bestDist) { bestDist = dist; best = { index: i, el, text: el.textContent.trim().replace(/\s+/g, ' ') }; }
        });
        return best;
    }
    function highlightBlock(section, blockIndex, bookmarkId) {
        const el = blockElements(section)[blockIndex];
        if (!el) return null;
        el.classList.add('epub-highlight');
        const ids = (el.dataset.bookmarkIds || '').split(',').filter(Boolean);
        if (!ids.includes(bookmarkId)) ids.push(bookmarkId);
        el.dataset.bookmarkIds = ids.join(',');
        return el;
    }
    function applyBookmarksToChapter(section, chapterIndex) {
        bookmarks.forEach((bm) => {
            if (bm.chapter === chapterIndex && bm.block_index != null && bm.block_index >= 0) {
                highlightBlock(section, bm.block_index, bm.id);
            }
        });
    }
    function removeBookmarkHighlight(bookmarkId) {
        document.querySelectorAll('.epub-highlight').forEach((el) => {
            const ids = (el.dataset.bookmarkIds || '').split(',').filter((id) => id && id !== bookmarkId);
            if (!ids.length) { el.classList.remove('epub-highlight'); delete el.dataset.bookmarkIds; }
            else el.dataset.bookmarkIds = ids.join(',');
        });
    }
    function goToBookmark(bm) {
        const jump = () => {
            const section = loaded.get(bm.chapter);
            if (section && bm.block_index != null && bm.block_index >= 0) {
                const el = blockElements(section)[bm.block_index];
                if (el) {
                    window.scrollTo({ top: window.scrollY + el.getBoundingClientRect().top - 84, behavior: 'auto' });
                    el.classList.add('epub-highlight-flash');
                    setTimeout(() => el.classList.remove('epub-highlight-flash'), 1600);
                    return;
                }
            }
            scrollToChapter(bm.chapter, bm.fraction);
        };
        if (loaded.has(bm.chapter)) jump();
        else loadThrough(bm.chapter).then(jump);
    }

    function nearestHeading(sectionEl) {
        const heads = sectionEl.querySelectorAll('.epub-chapter-body h1, .epub-chapter-body h2, .epub-chapter-body h3, .epub-chapter-body h4');
        let label = '';
        for (const h of heads) {
            if (sectionEl.offsetTop + h.offsetTop <= window.scrollY + 60) label = h.textContent.trim();
            else break;
        }
        return label;
    }

    // ── chapter loading ──────────────────────────────────────────────
    function loadChapter(i) {
        if (loaded.has(i)) return Promise.resolve(loaded.get(i));
        if (inflight.has(i)) return inflight.get(i);
        const p = fetch(`/api/epub/${FILE_ID}/chapter/${i}`)
            .then((r) => {
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                return r.json();
            })
            .then((data) => {
                inflight.delete(i);
                const section = document.createElement('section');
                section.className = 'epub-chapter';
                section.id = `epub-chapter-${i}`;
                section.dataset.index = i;
                const banner = document.createElement('div');
                banner.className = 'epub-chapter-banner';
                banner.innerHTML = '';
                const kicker = document.createElement('div');
                kicker.className = 'chapter-kicker';
                kicker.textContent = `Chapter ${i + 1} of ${TOTAL}`;
                const name = document.createElement('div');
                name.className = 'chapter-name';
                name.textContent = data.title || chapterTitle(i);
                banner.append(kicker, name);
                const body = document.createElement('div');
                body.className = 'epub-chapter-body';
                body.innerHTML = data.html || ''; // sanitized server-side
                section.append(banner, body);
                // Append in spine order even if fetches resolve out of order.
                insertInOrder(section);
                loaded.set(i, section);
                applyBookmarksToChapter(section, i);
                updateNav();
                // Prefetch exactly one chapter ahead to keep scrolling smooth.
                if (i + 1 < TOTAL) loadChapter(i + 1).catch(() => {});
                return section;
            })
            .catch((err) => {
                inflight.delete(i);
                const section = document.createElement('section');
                section.className = 'epub-chapter';
                section.id = `epub-chapter-${i}`;
                section.innerHTML = `<div class="epub-error"><p class="text-danger">Failed to load ${chapterTitle(i)}.</p><button class="btn btn-outline-secondary btn-sm" type="button">Retry</button></div>`;
                section.querySelector('button').addEventListener('click', () => {
                    section.remove(); loaded.delete(i); loadChapter(i).catch(() => {});
                });
                insertInOrder(section);
                loaded.set(i, section);
                throw err;
            });
        inflight.set(i, p);
        return p;
    }
    function insertInOrder(section) {
        const idx = Number(section.dataset.index);
        for (let j = idx + 1; j < TOTAL; j++) {
            const next = loaded.get(j);
            if (next && next.parentNode === bookEl) { bookEl.insertBefore(section, next); return; }
        }
        bookEl.appendChild(section);
    }
    // Load chapters sequentially up to (and including) `target`, in order,
    // so scrolling to a saved chapter finds everything above it present.
    async function loadThrough(target) {
        for (let i = 0; i <= target && i < TOTAL; i++) {
            nextToLoad = Math.max(nextToLoad, i + 1);
            await loadChapter(i).catch(() => {});
        }
        nextToLoad = Math.max(nextToLoad, target + 1);
    }
    // Load the next unloaded chapter when the reader nears the loaded end.
    function loadNext() {
        if (nextToLoad >= TOTAL) return;
        const i = nextToLoad++;
        loadChapter(i).catch(() => {});
    }

    // ── navigation ───────────────────────────────────────────────────
    function scrollToChapter(i, fraction) {
        if (i < 0 || i >= TOTAL) return;
        const doScroll = () => {
            const el = loaded.get(i);
            if (!el) return;
            const scrollable = Math.max(0, el.offsetHeight - window.innerHeight);
            window.scrollTo({ top: el.offsetTop + (fraction || 0) * scrollable, behavior: 'auto' });
        };
        if (loaded.has(i)) { doScroll(); return; }
        loadThrough(i).then(doScroll);
    }
    function goToChapter(i) { scrollToChapter(i, 0); }
    // TOC entries may point at a fragment inside a chapter document
    // (single-file books). Scroll to the anchor element when present.
    function goToTocEntry(entry) {
        const idx = Number(entry.index);
        if (!entry.fragment) { goToChapter(idx); return; }
        const scrollToFragment = () => {
            const section = loaded.get(idx);
            if (!section) { goToChapter(idx); return; }
            const sanitized = String(entry.fragment).replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
            const target = section.querySelector(`[id="${entry.fragment}"]`) ||
                           section.querySelector(`[id="${sanitized}"]`);
            if (target) window.scrollTo({ top: section.offsetTop + target.offsetTop - 70, behavior: 'auto' });
            else goToChapter(idx);
        };
        if (loaded.has(idx)) scrollToFragment();
        else loadThrough(idx).then(scrollToFragment);
    }
    prevBtn.addEventListener('click', () => goToChapter(currentChapter - 1));
    nextBtn.addEventListener('click', () => goToChapter(currentChapter + 1));

    function updateNav() {
        prevBtn.disabled = currentChapter <= 0;
        nextBtn.disabled = currentChapter >= TOTAL - 1;
        currentLabel.textContent = `${chapterTitle(currentChapter)} (${currentChapter + 1} / ${TOTAL})`;
        const pos = currentPosition();
        const overall = TOTAL ? ((currentChapter + pos.fraction) / TOTAL) * 100 : 0;
        progressBar.style.width = `${Math.min(100, Math.max(0, overall))}%`;
        document.querySelectorAll('.epub-toc-item').forEach((el) => {
            el.classList.toggle('active', Number(el.dataset.index) === currentChapter);
        });
    }

    // Track which chapter is under the top of the viewport.
    function detectCurrentChapter() {
        let found = 0;
        for (const idx of [...loaded.keys()].sort((a, b) => a - b)) {
            const el = loaded.get(idx);
            if (el.offsetTop <= window.scrollY + window.innerHeight * 0.3) found = idx;
            else break;
        }
        if (found !== currentChapter) {
            currentChapter = found;
            updateNav();
        }
    }
    let scrollTick = false;
    window.addEventListener('scroll', () => {
        if (scrollTick) return;
        scrollTick = true;
        requestAnimationFrame(() => {
            scrollTick = false;
            detectCurrentChapter();
            savePositionDebounced();
        });
    }, { passive: true });

    if ('IntersectionObserver' in window) {
        new IntersectionObserver((entries) => {
            if (entries.some((e) => e.isIntersecting)) loadNext();
        }, { rootMargin: '1600px 0px' }).observe(sentinel);
    } else {
        window.addEventListener('scroll', () => { if (window.innerHeight + window.scrollY > document.body.scrollHeight - 800) loadNext(); }, { passive: true });
    }

    // ── TOC + bookmarks drawer ───────────────────────────────────────
    function renderToc() {
        tocList.innerHTML = '';
        const entries = (BOOK.toc && BOOK.toc.length)
            ? BOOK.toc.map((e) => ({ index: e.index, fragment: e.fragment || '', title: e.title }))
            : CHAPTERS.map((ch, i) => ({ index: i, fragment: '', title: ch.title }));
        entries.forEach((entry, pos) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'epub-toc-item' + (entry.index === currentChapter && !entry.fragment ? ' active' : '');
            btn.dataset.index = entry.index;
            const num = document.createElement('span');
            num.className = 'num'; num.textContent = `${pos + 1}.`;
            const label = document.createElement('span');
            label.textContent = entry.title || `Chapter ${entry.index + 1}`;
            btn.append(num, label);
            btn.addEventListener('click', () => { closeDrawer(); goToTocEntry(entry); });
            tocList.appendChild(btn);
        });
    }
    function renderBookmarks() {
        bookmarkList.innerHTML = '';
        if (!bookmarks.length) {
            bookmarkList.innerHTML = '<p class="text-secondary small">No bookmarks yet.</p>';
            return;
        }
        bookmarks.slice().sort((a, b) => a.chapter - b.chapter || a.fraction - b.fraction)
            .forEach((bm) => {
                const row = document.createElement('div');
                row.className = 'd-flex gap-1 align-items-stretch';
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'epub-bookmark-item flex-grow-1';
                const num = document.createElement('span');
                num.className = 'num'; num.textContent = `Ch. ${bm.chapter + 1}`;
                const label = document.createElement('span');
                label.textContent = bm.label || chapterTitle(bm.chapter);
                btn.append(num, label);
                if (bm.snippet) {
                    const snippet = document.createElement('span');
                    snippet.className = 'epub-bookmark-snippet';
                    snippet.textContent = `“${bm.snippet}”`;
                    snippet.title = bm.snippet;
                    btn.appendChild(snippet);
                }
                btn.addEventListener('click', () => { closeDrawer(); goToBookmark(bm); });
                const del = document.createElement('button');
                del.type = 'button';
                del.className = 'btn btn-sm btn-outline-danger align-self-center';
                del.title = 'Delete bookmark';
                del.innerHTML = '<i class="fas fa-xmark"></i>';
                del.addEventListener('click', () => {
                    bookmarks = bookmarks.filter((b) => b.id !== bm.id);
                    removeBookmarkHighlight(bm.id);
                    persist({ bookmarks });
                    renderBookmarks();
                });
                row.append(btn, del);
                bookmarkList.appendChild(row);
            });
    }
    function addBookmark() {
        const pos = currentPosition();
        const block = middleBlock();
        const bm = {
            id: `bm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
            chapter: pos.chapter,
            fraction: pos.fraction,
            label: pos.heading || chapterTitle(pos.chapter),
            block_index: block ? block.index : -1,
            snippet: block ? block.text.slice(0, 240) : '',
            created_at: new Date().toISOString(),
        };
        bookmarks.push(bm);
        if (block) highlightBlock(loaded.get(pos.chapter), block.index, bm.id);
        persist({ bookmarks });
        renderBookmarks();
        return bm;
    }
    function openDrawer() { drawer.classList.add('open'); overlay.classList.add('open'); renderToc(); renderBookmarks(); }
    function closeDrawer() { drawer.classList.remove('open'); overlay.classList.remove('open'); }
    document.getElementById('tocBtn').addEventListener('click', openDrawer);
    document.getElementById('settingsBtn').addEventListener('click', openDrawer);
    document.getElementById('drawerClose').addEventListener('click', closeDrawer);
    overlay.addEventListener('click', closeDrawer);
    document.getElementById('addBookmarkBtn').addEventListener('click', addBookmark);
    document.getElementById('bookmarkBtn').addEventListener('click', () => {
        addBookmark();
        const btn = document.getElementById('bookmarkBtn');
        btn.classList.add('text-warning'); // brief visual confirmation
        setTimeout(() => btn.classList.remove('text-warning'), 1200);
    });

    // ── display settings ─────────────────────────────────────────────
    function applySettings() {
        document.documentElement.style.setProperty('--reader-font-size', `${settings.font_size}px`);
        document.documentElement.style.setProperty('--reader-line-height', settings.line_height);
        document.body.dataset.readerTheme = settings.theme;
        bookEl.classList.remove('reader-width-narrow', 'reader-width-comfortable', 'reader-width-wide');
        bookEl.classList.add(`reader-width-${settings.width}`);
        const fs = document.getElementById('fontSizeRange');
        const lh = document.getElementById('lineHeightRange');
        if (fs) { fs.value = settings.font_size; document.getElementById('fontSizeVal').textContent = `${settings.font_size}px`; }
        if (lh) { lh.value = settings.line_height; document.getElementById('lineHeightVal').textContent = Number(settings.line_height).toFixed(1); }
        document.querySelectorAll('[data-theme]').forEach((b) => b.classList.toggle('active', b.dataset.theme === settings.theme));
        document.querySelectorAll('[data-width]').forEach((b) => b.classList.toggle('active', b.dataset.width === settings.width));
    }
    function saveSettingsDebounced() {
        clearTimeout(settingsTimer);
        settingsTimer = setTimeout(() => persist({ settings }), 500);
    }
    document.getElementById('fontSizeRange').addEventListener('input', (e) => {
        settings.font_size = Number(e.target.value); applySettings(); saveSettingsDebounced();
    });
    document.getElementById('lineHeightRange').addEventListener('input', (e) => {
        settings.line_height = Number(e.target.value); applySettings(); saveSettingsDebounced();
    });
    document.querySelectorAll('[data-theme]').forEach((b) => b.addEventListener('click', () => {
        settings.theme = b.dataset.theme; applySettings(); saveSettingsDebounced();
    }));
    document.querySelectorAll('[data-width]').forEach((b) => b.addEventListener('click', () => {
        settings.width = b.dataset.width; applySettings(); saveSettingsDebounced();
    }));

    // ── resume banner ────────────────────────────────────────────────
    const resumeBanner = document.getElementById('resumeBanner');
    if (savedPosition.chapter > 0 || savedPosition.fraction > 0.05) {
        document.getElementById('resumeMsg').textContent =
            `Left off in ${chapterTitle(savedPosition.chapter)}${savedPosition.heading ? ` — ${savedPosition.heading}` : ''}.`;
        resumeBanner.classList.remove('d-none');
    }
    document.getElementById('resumeBtn').addEventListener('click', () => {
        resumeBanner.classList.add('d-none');
        restoring = true;
        loadThrough(savedPosition.chapter).then(() => {
            currentChapter = savedPosition.chapter;
            scrollToChapter(savedPosition.chapter, savedPosition.fraction);
            setTimeout(() => { restoring = false; detectCurrentChapter(); updateNav(); }, 300);
        });
    });
    document.getElementById('resumeDismiss').addEventListener('click', () => resumeBanner.classList.add('d-none'));

    // ── initial load ─────────────────────────────────────────────────
    applySettings();
    renderToc();
    renderBookmarks();
    updateNav();
    const startChapter = Math.min(Math.max(0, savedPosition.chapter || 0), TOTAL - 1);
    restoring = true;
    loadThrough(startChapter).then(() => {
        currentChapter = startChapter;
        if (savedPosition.chapter > 0 || savedPosition.fraction > 0.05) {
            scrollToChapter(startChapter, savedPosition.fraction || 0);
        }
        setTimeout(() => { restoring = false; detectCurrentChapter(); updateNav(); }, 300);
        // Start the lazy tail: the sentinel observer takes it from here,
        // but kick the next chapter now so the first scroll feels instant.
        loadNext();
    });
})();
