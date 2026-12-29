"""EPUB reader — AO3-style continuous-scroll reading of encrypted EPUBs.

An EPUB is a ZIP containing an OPF manifest/spine, a TOC (NCX for EPUB 2,
``<nav>`` for EPUB 3), XHTML chapters, and assets (images, fonts, ...).

This module never serves raw EPUB markup: chapter XHTML is rebuilt through
an allowlist sanitizer (scripts, event handlers, ``javascript:`` URLs,
external resources and unknown tags are dropped) and relative ``src``/``href``
values are rewritten to vault asset endpoints.  Decrypted bytes only ever
exist in RAM; a small bounded in-memory cache (plaintext, RAM-only, keyed by
vault file stat) avoids re-decrypting the whole book for every chapter.

Pure parsing helpers (``parse_book`` / ``sanitize_chapter``) operate on a
``bytes``/``BytesIO`` and are unit-testable without Flask or the vault.
"""

import html as _html
import io
import posixpath
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from collections import OrderedDict
from dataclasses import dataclass, field
from html.parser import HTMLParser

from flask import Response as _Response
from flask import abort, jsonify, render_template
from flask import request as _request

import config as _config
from models import (
    get_epub_preferences,
    set_epub_preferences,
)
from models import (
    get_file as _get_file,
)

from .auth import _get_encryptor, _get_master_key


# ── errors ──────────────────────────────────────────────────────────
class EpubError(ValueError):
    """Raised when a file is not a readable EPUB (bad zip, no container/OPF)."""


# ── constants ───────────────────────────────────────────────────────
_XHTML_TYPES = {'application/xhtml+xml', 'text/html', 'application/html'}
_NCX_TYPE = 'application/x-dtbncx+xml'
_CACHE_MAX_BOOKS = 2
_CACHE_MAX_BYTES = 96 * 1024 * 1024  # don't retain plaintext above this

_ASSET_MIME = {
    '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
    '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml',
    '.avif': 'image/avif', '.bmp': 'image/bmp',
    '.woff': 'font/woff', '.woff2': 'font/woff2',
    '.ttf': 'font/ttf', '.otf': 'font/otf',
    '.css': 'text/css', '.txt': 'text/plain',
    '.mp3': 'audio/mpeg', '.m4a': 'audio/mp4', '.ogg': 'audio/ogg',
    '.mp4': 'video/mp4', '.webm': 'video/webm',
}
# Only these extensions may be served through the asset endpoint.  HTML/XML
# documents are never served raw (they go through the sanitizer instead).
_ASSET_EXTS = set(_ASSET_MIME)

# ── XML helpers (namespace-agnostic, by local name) ────────────────
def _local(tag: str) -> str:
    return tag.rsplit('}', 1)[-1].rsplit(':', 1)[-1].lower()


def _children(elem, name: str):
    return [c for c in elem if _local(c.tag) == name]


def _first(elem, name: str):
    for c in elem.iter():
        if _local(c.tag) == name:
            return c
    return None


def _text(elem) -> str:
    return ' '.join(''.join(elem.itertext()).split())


def _parse_xml(data: bytes, what: str) -> ET.Element:
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise EpubError(f'Invalid {what} XML: {exc}') from exc


def _resolve(base_dir: str, href: str) -> str | None:
    """Resolve a relative EPUB href against *base_dir* → normalized zip path.

    Returns None for external URLs, ``..`` escapes above the zip root, and
    empty hrefs.  Fragments/queries are stripped.
    """
    if not href:
        return None
    href = href.strip()
    if not href or href.startswith('#'):
        return None
    if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', href):
        return None  # scheme URL (http:, javascript:, data:, ...)
    href = href.split('#', 1)[0].split('?', 1)[0]
    if not href:
        return None
    href = urllib.parse.unquote(href)
    joined = posixpath.normpath(posixpath.join(base_dir, href)) if base_dir else posixpath.normpath(href)
    if joined.startswith('../') or joined == '..' or joined.startswith('/'):
        return None
    return joined


def _dir_of(path: str) -> str:
    return posixpath.dirname(path)


# ── book model ──────────────────────────────────────────────────────
@dataclass
class _Chapter:
    index: int
    href: str          # normalized zip path of the XHTML document
    title: str = ''    # TOC label if any, else first heading, else filename
    manifest_id: str = ''


@dataclass
class _Book:
    title: str
    creator: str
    language: str
    chapters: list[_Chapter] = field(default_factory=list)
    # TOC entries in reading order: {index, fragment, title}.  Multiple
    # entries may share one spine document (single-file books use
    # fragment links like Text/ch1.xhtml#part2).
    toc: list = field(default_factory=list)
    asset_paths: set = field(default_factory=set)   # normalized zip paths servable via /asset
    spine_by_path: dict = field(default_factory=dict)  # zip path -> chapter index

    def meta(self) -> dict:
        return {
            'title': self.title,
            'creator': self.creator,
            'language': self.language,
            'chapters': [
                {'index': c.index, 'title': c.title, 'href': c.href}
                for c in self.chapters
            ],
            'toc': self.toc,
        }


# ── parsing ─────────────────────────────────────────────────────────
def _opf_path(zf: zipfile.ZipFile) -> str:
    try:
        root = _parse_xml(zf.read('META-INF/container.xml'), 'container')
    except KeyError as exc:
        raise EpubError('Missing META-INF/container.xml') from exc
    for el in root.iter():
        if _local(el.tag) == 'rootfile' and el.get('media-type') == 'application/oebps-package+xml':
            path = el.get('full-path')
            if path:
                return path
    raise EpubError('No OPF rootfile declared in container.xml')


def _parse_opf(zf: zipfile.ZipFile, opf_path: str):
    """Return (metadata dict, manifest {id: item}, spine [idref, ...])."""
    root = _parse_xml(zf.read(opf_path), 'OPF')
    meta = {'title': '', 'creator': '', 'language': ''}
    metadata = _first(root, 'metadata')
    if metadata is not None:
        for el in metadata:
            name = _local(el.tag)
            if name == 'title' and not meta['title']:
                meta['title'] = _text(el)
            elif name == 'creator' and not meta['creator']:
                meta['creator'] = _text(el)
            elif name == 'language' and not meta['language']:
                meta['language'] = _text(el)
    manifest = {}
    m_el = _first(root, 'manifest')
    if m_el is not None:
        for item in _children(m_el, 'item'):
            item_id, href = item.get('id'), item.get('href')
            if item_id and href:
                manifest[item_id] = {
                    'id': item_id,
                    'href': href,
                    'media_type': (item.get('media-type') or '').lower(),
                    'properties': (item.get('properties') or '').lower(),
                }
    spine = []
    s_el = _first(root, 'spine')
    if s_el is not None:
        for ref in _children(s_el, 'itemref'):
            if ref.get('linear', 'yes') != 'no' and ref.get('idref'):
                spine.append(ref.get('idref'))
    return meta, manifest, spine, _dir_of(opf_path)


def _chapter_title(zf: zipfile.ZipFile, path: str, fallback: str) -> str:
    """First heading text in a chapter document, or *fallback*."""
    try:
        raw = zf.read(path)
    except KeyError:
        return fallback
    return _first_heading(raw) or fallback


class _HeadingScanner(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = None
        self._depth = 0
        self._buf = []

    def handle_starttag(self, tag, attrs):
        if self.found is None and tag in ('h1', 'h2', 'h3', 'h4', 'h5', 'h6') and self._depth == 0:
            self._depth = 1
        elif self._depth:
            self._depth += 1

    def handle_endtag(self, tag):
        if self._depth:
            self._depth -= 1
            if self._depth == 0 and self.found is None:
                self.found = ' '.join(''.join(self._buf).split())

    def handle_data(self, data):
        if self._depth:
            self._buf.append(data)


def _first_heading(raw: bytes) -> str:
    try:
        scanner = _HeadingScanner()
        scanner.feed(raw.decode('utf-8', errors='replace'))
        scanner.close()
        return scanner.found or ''
    except Exception:
        return ''


def _parse_ncx_toc(zf: zipfile.ZipFile, ncx_path: str) -> list[tuple[str, str]]:
    """[(label, href), ...] in reading order from an EPUB 2 NCX."""
    try:
        root = _parse_xml(zf.read(ncx_path), 'NCX')
    except KeyError:
        return []
    entries = []

    def walk(elem):
        for child in elem:
            if _local(child.tag) == 'navpoint':
                label_el = _first(child, 'text')
                content = _first(child, 'content')
                if content is not None and content.get('src'):
                    entries.append((_text(label_el) if label_el is not None else '', content.get('src')))
                walk(child)  # nested navPoints (sub-chapters)
            else:
                walk(child)

    nav_map = _first(root, 'navmap')
    if nav_map is not None:
        walk(nav_map)
    return entries


def _parse_nav_toc(zf: zipfile.ZipFile, nav_path: str) -> list[tuple[str, str]]:
    """[(label, href), ...] from an EPUB 3 <nav epub:type="toc"> document."""
    try:
        raw = zf.read(nav_path)
    except KeyError:
        return []
    root = None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    # Prefer the nav element marked toc; fall back to the first <nav>.
    nav = None
    for el in root.iter():
        if _local(el.tag) == 'nav' and 'toc' in (el.get('{http://www.idpf.org/2007/ops}type') or '').lower():
            nav = el
            break
    if nav is None:
        nav = _first(root, 'nav')
    if nav is None:
        return []
    entries = []
    for a in nav.iter():
        if _local(a.tag) == 'a' and a.get('href'):
            entries.append((_text(a), a.get('href')))
    return entries


def parse_book(data) -> _Book:
    """Parse EPUB bytes (``bytes`` or binary file-like) into a ``_Book``.

    Raises ``EpubError`` for non-EPUB input.
    """
    if isinstance(data, (bytes, bytearray)):
        data = io.BytesIO(bytes(data))
    try:
        zf = zipfile.ZipFile(data)
    except zipfile.BadZipFile as exc:
        raise EpubError('Not a ZIP/EPUB archive') from exc
    with zf:
        opf_path = _opf_path(zf)
        meta, manifest, spine, opf_dir = _parse_opf(zf, opf_path)

        # Spine → chapters (XHTML documents only; skip nav/ncx by media type
        # and by the 'nav' property flag).
        chapters: list[_Chapter] = []
        by_path: dict[str, int] = {}
        for idref in spine:
            item = manifest.get(idref)
            if not item or item['media_type'] not in _XHTML_TYPES or 'nav' in item['properties'].split():
                continue
            path = _resolve(opf_dir, item['href'])
            if not path or path in by_path:
                continue
            by_path[path] = len(chapters)
            chapters.append(_Chapter(index=len(chapters), href=path,
                                     title='', manifest_id=idref))
        if not chapters:
            # Fallback: every XHTML manifest item, in manifest order.
            for item in manifest.values():
                if item['media_type'] not in _XHTML_TYPES or 'nav' in item['properties'].split():
                    continue
                path = _resolve(opf_dir, item['href'])
                if path and path not in by_path:
                    by_path[path] = len(chapters)
                    chapters.append(_Chapter(index=len(chapters), href=path,
                                             title='', manifest_id=item['id']))
        if not chapters:
            raise EpubError('EPUB has no readable chapters')

        # TOC: NCX first, then EPUB 3 nav document.  First label per chapter wins.
        toc_entries: list[tuple[str, str]] = []
        for item in manifest.values():
            if item['media_type'] == _NCX_TYPE:
                p = _resolve(opf_dir, item['href'])
                if p:
                    toc_entries = _parse_ncx_toc(zf, p)
                    break
        if not toc_entries:
            for item in manifest.values():
                if 'nav' in item['properties'].split():
                    p = _resolve(opf_dir, item['href'])
                    if p:
                        toc_entries = _parse_nav_toc(zf, p)
                        break
        labelled = set()
        for label, href in toc_entries:
            path = _resolve(opf_dir, href)
            if path and path in by_path and by_path[path] not in labelled:
                chapters[by_path[path]].title = label.strip()
                labelled.add(by_path[path])

        for ch in chapters:
            if not ch.title:
                fallback = posixpath.splitext(posixpath.basename(ch.href))[0].replace('_', ' ').replace('-', ' ').strip() or f'Chapter {ch.index + 1}'
                ch.title = _chapter_title(zf, ch.href, fallback)

        # Build the TOC after chapter titles are known, so fragment-only
        # entries still get a sensible title when the label is empty.
        toc = []
        seen_toc = set()
        for label, href in toc_entries:
            path = _resolve(opf_dir, href)
            if not path or path not in by_path:
                continue
            idx = by_path[path]
            fragment = href.split('#', 1)[1] if '#' in href else ''
            if (idx, fragment) not in seen_toc:
                seen_toc.add((idx, fragment))
                toc.append({'index': idx, 'fragment': fragment,
                            'title': label.strip() or chapters[idx].title})
        if not toc:
            toc = [{'index': c.index, 'fragment': '', 'title': c.title}
                   for c in chapters]

        # Servable assets: every manifest resource except documents.
        asset_paths = set()
        for item in manifest.values():
            if item['media_type'] in _XHTML_TYPES or item['media_type'] == _NCX_TYPE:
                continue
            path = _resolve(opf_dir, item['href'])
            if path and posixpath.splitext(path)[1].lower() in _ASSET_EXTS:
                asset_paths.add(path)

        if not meta['title']:
            meta['title'] = posixpath.splitext(posixpath.basename(opf_path))[0]
        return _Book(title=meta['title'], creator=meta['creator'],
                     language=meta['language'], chapters=chapters, toc=toc,
                     asset_paths=asset_paths, spine_by_path=by_path)


# ── chapter sanitizer ──────────────────────────────────────────────
_ALLOWED_TAGS = {
    'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'div', 'span', 'section',
    'article', 'header', 'footer', 'blockquote', 'pre', 'code',
    'ul', 'ol', 'li', 'dl', 'dt', 'dd',
    'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td', 'caption',
    'hr', 'br', 'img', 'figure', 'figcaption',
    'a', 'strong', 'b', 'em', 'i', 'u', 's', 'small', 'sub', 'sup',
    'q', 'cite', 'abbr', 'time', 'aside', 'main', 'ruby', 'rt', 'rp',
}
_VOID_TAGS = {'hr', 'br', 'img'}
# Drop-listed tags that never have an end tag (void).  They must never
# open a drop subtree — a self-closing <link>/<meta> in <head> would
# otherwise leave the counter stuck and discard the whole chapter body.
_DROP_VOID = {'meta', 'link', 'base', 'input', 'embed', 'source', 'track'}
_DROP_SUBTREE = {
    'script', 'style', 'iframe', 'object', 'embed', 'form', 'input',
    'button', 'select', 'textarea', 'noscript', 'template', 'svg', 'math',
    'video', 'audio', 'source', 'track', 'base', 'link', 'meta', 'title',
    'head', 'xml',
}
_SAFE_ID = re.compile(r'[^A-Za-z0-9_-]+')


def _esc_attr(value: str) -> str:
    return _html.escape(value, quote=True)


class _Sanitizer(HTMLParser):
    def __init__(self, base_dir, spine_by_path, asset_paths, asset_url_for):
        super().__init__(convert_charrefs=True)
        self.base_dir = base_dir
        self.spine_by_path = spine_by_path
        self.asset_paths = asset_paths
        self.asset_url_for = asset_url_for
        self.out: list[str] = []
        self._drop_depth = 0
        self._open: list[str] = []

    # -- URL rewriting -------------------------------------------------
    def _rewrite(self, url: str) -> str | None:
        """Return a safe rewritten URL, or None to drop the attribute."""
        if not url:
            return None
        url = url.strip()
        if url.startswith('#'):
            return '#' + _SAFE_ID.sub('-', url[1:]).strip('-') or '#'
        if re.match(r'(?i)javascript:|vbscript:|file:', url):
            return None
        if url.lower().startswith('data:'):
            if url.lower().startswith('data:image/'):
                return url
            return None
        if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', url):
            return None  # http:, mailto:, tel:, ... — drop external links
        path = _resolve(self.base_dir, url)
        if path is None:
            return None
        frag = ''
        if '#' in url:
            frag = '#' + url.split('#', 1)[1]
        if path in self.spine_by_path:
            return f'#epub-chapter-{self.spine_by_path[path]}{frag}'
        if path in self.asset_paths:
            return self.asset_url_for(path)
        return None

    # -- HTMLParser hooks ---------------------------------------------
    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in _DROP_VOID:
            return  # void: no subtree, never touches the drop counter
        if self._drop_depth:
            if tag in _DROP_SUBTREE:
                self._drop_depth += 1
            return
        if tag in _DROP_SUBTREE:
            self._drop_depth = 1
            return
        if tag not in _ALLOWED_TAGS:
            return  # unwrap unknown elements, keep their children
        attr_map = {k.lower(): v for k, v in attrs if v is not None}
        kept: list[str] = []
        # Preserve ids on every element (sanitized) — TOC fragment links
        # and in-book anchors target divs/sections as often as headings.
        if attr_map.get('id'):
            kept.append(f'id="{_esc_attr(_SAFE_ID.sub("-", attr_map["id"]).strip("-"))}"')
        if tag == 'img':
            src = self._rewrite(attr_map.get('src', ''))
            if not src:
                return  # drop images with no servable source
            kept.append(f'src="{_esc_attr(src)}"')
            if attr_map.get('alt'):
                kept.append(f'alt="{_esc_attr(attr_map["alt"])}"')
            kept.append('loading="lazy" decoding="async"')
        if tag == 'a':
            href = self._rewrite(attr_map.get('href', ''))
            if href:
                kept.append(f'href="{_esc_attr(href)}"')
            if attr_map.get('title'):
                kept.append(f'title="{_esc_attr(attr_map["title"])}"')
        self.out.append(f'<{tag}{" " + " ".join(kept) if kept else ""}>')
        if tag not in _VOID_TAGS:
            self._open.append(tag)

    def handle_startendtag(self, tag, attrs):
        if tag.lower() in _DROP_SUBTREE or tag.lower() in _DROP_VOID:
            return  # self-closing drop element: no subtree to skip
        self.handle_starttag(tag, attrs)
        if tag.lower() in _ALLOWED_TAGS and tag.lower() not in _VOID_TAGS and self._open:
            self.out.append(f'</{self._open.pop()}>')

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self._drop_depth:
            if tag in _DROP_SUBTREE and tag not in _DROP_VOID:
                self._drop_depth -= 1
            return
        if tag in _VOID_TAGS or tag not in _ALLOWED_TAGS or tag not in self._open:
            return
        # Close any unclosed children first, then this tag.
        while self._open and self._open[-1] != tag:
            self.out.append(f'</{self._open.pop()}>')
        if self._open:
            self._open.pop()
            self.out.append(f'</{tag}>')

    def handle_data(self, data):
        if not self._drop_depth:
            self.out.append(_html.escape(data))

    def handle_comment(self, data):  # drop comments
        pass

    def handle_decl(self, decl):     # drop doctype
        pass

    def handle_pi(self, data):
        pass

    def close(self):
        super().close()
        while self._open:
            self.out.append(f'</{self._open.pop()}>')
        return ''.join(self.out)


def sanitize_chapter(raw: bytes, base_dir: str, spine_by_path: dict,
                     asset_paths: set, asset_url_for) -> str:
    """Sanitize one chapter document → safe HTML fragment for innerHTML."""
    sanitizer = _Sanitizer(base_dir, spine_by_path, asset_paths, asset_url_for)
    sanitizer.feed(raw.decode('utf-8', errors='replace'))
    return sanitizer.close()


# ── vault loading + bounded cache ──────────────────────────────────
_cache: OrderedDict[tuple, tuple[_Book, io.BytesIO | None]] = OrderedDict()


def _clear_cache():
    _cache.clear()


def _decrypt_to_bytesio(enc, vault_path: str) -> io.BytesIO:
    buf = io.BytesIO()
    for chunk in enc.decrypt_full(vault_path):
        buf.write(chunk)
    buf.seek(0)
    return buf


def _current_uid() -> int:
    from flask_login import current_user as cu
    return cu.id


def _cached_book(uid: int, file_id: int, enc, vault_path: str):
    import os
    st = os.stat(vault_path)
    key = (uid, file_id, st.st_mtime_ns, st.st_size)
    if key in _cache:
        _cache.move_to_end(key)
        return _cache[key]
    buf = _decrypt_to_bytesio(enc, vault_path)
    book = parse_book(buf)
    buf.seek(0)
    if len(buf.getvalue()) <= _CACHE_MAX_BYTES:
        _cache[key] = (book, buf)  # retain plaintext (RAM only) for next chapter
    else:
        _cache[key] = (book, None)  # meta only; handlers re-decrypt per request
    while len(_cache) > _CACHE_MAX_BOOKS:
        _cache.popitem(last=False)
    return _cache[key]


def _book_and_buffer(file_id: int):
    """Handler helper: (book, buffer, error_response_tuple_or_None)."""
    enc = _get_encryptor()
    if enc is None:
        return None, None, (jsonify({'error': 'Vault is locked'}), 403)
    f = _get_file(file_id, _current_uid(), key=_get_master_key())
    if not f or f['is_directory']:
        return None, None, (jsonify({'error': 'Not found'}), 404)
    import os
    if not f.get('vault_filename'):
        return None, None, (jsonify({'error': 'File missing from vault'}), 404)
    vault_path = os.path.join(_config.VAULT_DIR, f['vault_filename'])
    if not os.path.exists(vault_path):
        return None, None, (jsonify({'error': 'File missing from vault'}), 404)
    try:
        book, buf = _cached_book(_current_uid(), file_id, enc, vault_path)
    except EpubError as exc:
        return None, None, (jsonify({'error': str(exc)}), 422)
    if buf is None:
        buf = _decrypt_to_bytesio(enc, vault_path)
    return book, buf, None


# ── prefs validation ───────────────────────────────────────────────
def _clamp_int(value, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def _clamp_float(value, default: float, lo: float, hi: float) -> float:
    try:
        return max(lo, min(hi, float(value)))
    except (TypeError, ValueError):
        return default


def _validate_position(data) -> dict | None:
    if not isinstance(data, dict):
        return None
    return {
        'chapter': _clamp_int(data.get('chapter', 0), 0, 0, 1_000_000),
        'fraction': _clamp_float(data.get('fraction', 0.0), 0.0, 0.0, 1.0),
        'heading': str(data.get('heading', ''))[:200],
    }


def _validate_bookmarks(data) -> list | None:
    if not isinstance(data, list):
        return None
    out, seen = [], set()
    for item in data[:100]:
        if not isinstance(item, dict):
            continue
        bid = re.sub(r'[^A-Za-z0-9_-]', '', str(item.get('id', '')))[:32]
        if not bid or bid in seen:
            continue
        seen.add(bid)
        out.append({
            'id': bid,
            'chapter': _clamp_int(item.get('chapter', 0), 0, 0, 1_000_000),
            'fraction': _clamp_float(item.get('fraction', 0.0), 0.0, 0.0, 1.0),
            'label': str(item.get('label', ''))[:200],
            # The highlighted block of text: ordinal among block elements
            # in the chapter body + a display snippet of its text.
            'block_index': _clamp_int(item.get('block_index', -1), -1, -1, 1_000_000),
            'snippet': str(item.get('snippet', ''))[:500],
            'created_at': str(item.get('created_at', ''))[:32],
        })
    return out


def _validate_settings(data) -> dict | None:
    if not isinstance(data, dict):
        return None
    return {
        'font_size': _clamp_int(data.get('font_size', 18), 18, 14, 32),
        'line_height': _clamp_float(data.get('line_height', 1.7), 1.7, 1.4, 2.2),
        'theme': data.get('theme') if data.get('theme') in ('light', 'dark', 'sepia') else 'dark',
        'width': data.get('width') if data.get('width') in ('narrow', 'comfortable', 'wide') else 'comfortable',
    }


# ── Flask handlers ─────────────────────────────────────────────────
def _is_epub_file(f) -> bool:
    name = (f.get('name') or '').lower()
    mime = (f.get('mime_type') or '').lower()
    return name.endswith('.epub') or mime == 'application/epub+zip'


def epub_reader(file_id):
    """EPUB reader page (continuous-scroll, AO3-style)."""
    from cryptography.exceptions import InvalidTag as _InvalidTag
    from flask_login import current_user as cu

    try:
        f = _get_file(file_id, cu.id, key=_get_master_key())
        if not f or f['is_directory']:
            return jsonify({'error': 'Not found'}), 404
        prefs = get_epub_preferences(cu.id, file_id, key=_get_master_key())
        book, _buf, err = _book_and_buffer(file_id)
        if err:
            # Keep the reader shell for a friendly error state, but surface
            # the status code (422 for unparseable EPUBs, 403/404 as usual).
            status = err[1] if isinstance(err, tuple) else 422
            if status in (403, 404):
                return err
            return render_template('epub.html', file=dict(f), book=None,
                                   prefs=prefs, error='This file could not be read as an EPUB.'), status
        return render_template('epub.html', file=dict(f), book=book.meta(),
                               prefs=prefs, error=None)
    except _InvalidTag:
        return jsonify({'error': 'Not found'}), 403


def api_epub_meta(file_id):
    """Book metadata + chapter table of contents."""
    book, _buf, err = _book_and_buffer(file_id)
    if err:
        return err
    return jsonify(book.meta())


def api_epub_chapter(file_id, index: int):
    """One sanitized chapter as an HTML fragment."""
    book, buf, err = _book_and_buffer(file_id)
    if err:
        return err
    if index < 0 or index >= len(book.chapters):
        return jsonify({'error': 'Chapter not found'}), 404
    chapter = book.chapters[index]
    try:
        with zipfile.ZipFile(buf) as zf:
            raw = zf.read(chapter.href)
    except KeyError:
        return jsonify({'error': 'Chapter missing from archive'}), 404
    except zipfile.BadZipFile:
        return jsonify({'error': 'Invalid EPUB archive'}), 422
    html = sanitize_chapter(
        raw, _dir_of(chapter.href), book.spine_by_path, book.asset_paths,
        lambda p: f'/api/epub/{file_id}/asset?path={urllib.parse.quote(p, safe="")}',
    )
    return jsonify({'index': chapter.index, 'title': chapter.title, 'html': html})


def api_epub_asset(file_id):
    """Serve one manifest-declared asset (image/font/…) from the EPUB."""
    path = _request.args.get('path', '')
    if not path:
        return jsonify({'error': 'Missing path'}), 400
    book, buf, err = _book_and_buffer(file_id)
    if err:
        return err
    # Normalize + reject traversal / absolute paths before the whitelist check.
    normalized = posixpath.normpath(urllib.parse.unquote(path))
    if normalized.startswith('../') or normalized == '..' or normalized.startswith('/'):
        return jsonify({'error': 'Invalid path'}), 400
    if normalized not in book.asset_paths:
        return jsonify({'error': 'Asset not found'}), 404
    try:
        with zipfile.ZipFile(buf) as zf:
            data = zf.read(normalized)
    except KeyError:
        return jsonify({'error': 'Asset not found'}), 404
    ext = posixpath.splitext(normalized)[1].lower()
    resp = _Response(data, mimetype=_ASSET_MIME.get(ext, 'application/octet-stream'))
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Cache-Control'] = 'private, max-age=3600'
    return resp


def api_get_epub_prefs(file_id):
    from cryptography.exceptions import InvalidTag as _InvalidTag
    from flask_login import current_user as cu

    try:
        f = _get_file(file_id, cu.id, key=_get_master_key())
        if not f:
            return jsonify({'error': 'Not found'}), 404
        return jsonify(get_epub_preferences(cu.id, file_id, key=_get_master_key()))
    except _InvalidTag:
        return abort(403)


def api_set_epub_prefs(file_id):
    from flask_login import current_user as cu

    f = _get_file(file_id, cu.id, key=_get_master_key())
    if not f:
        return jsonify({'error': 'Not found'}), 404
    data = _request.get_json(silent=True) or {}
    allowed = {}
    if 'position' in data:
        pos = _validate_position(data['position'])
        if pos is not None:
            allowed['position'] = pos
    if 'bookmarks' in data:
        marks = _validate_bookmarks(data['bookmarks'])
        if marks is not None:
            allowed['bookmarks'] = marks
    if 'settings' in data:
        settings = _validate_settings(data['settings'])
        if settings is not None:
            allowed['settings'] = settings
    if allowed:
        set_epub_preferences(cu.id, file_id, key=_get_master_key(), **allowed)
    return jsonify({'success': True})
