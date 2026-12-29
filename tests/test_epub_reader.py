"""EPUB reader tests — parsing, sanitization, assets, prefs, e2e upload."""

import io
import zipfile

CONTAINER = """<?xml version="1.0"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"""

OPF = """<?xml version="1.0"?>
<package xmlns="http://www.idpf.org/2007/opf" unique-identifier="id" version="2.0">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:title>Test Book</dc:title><dc:creator>Test Author</dc:creator>
    <dc:language>en</dc:language><dc:identifier id="id">urn:test:1</dc:identifier>
  </metadata>
  <manifest>
    <item id="ncx" href="toc.ncx" media-type="application/x-dtbncx+xml"/>
    <item id="c1" href="Text/ch1.xhtml" media-type="application/xhtml+xml"/>
    <item id="c2" href="Text/ch2.xhtml" media-type="application/xhtml+xml"/>
    <item id="img1" href="Images/cover.png" media-type="image/png"/>
  </manifest>
  <spine toc="ncx"><itemref idref="c1"/><itemref idref="c2"/></spine>
</package>"""

NCX = """<?xml version="1.0"?>
<ncx xmlns="http://www.daisy.org/z3986/2005/ncx/" version="2005-1">
  <head><meta name="dtb:uid" content="urn:test:1"/></head>
  <docTitle><text>Test Book</text></docTitle>
  <navMap>
    <navPoint id="np1" playOrder="1"><navLabel><text>Chapter One</text></navLabel><content src="Text/ch1.xhtml"/></navPoint>
    <navPoint id="np2" playOrder="2"><navLabel><text>Chapter Two</text></navLabel><content src="Text/ch2.xhtml"/></navPoint>
  </navMap>
</ncx>"""

CH1 = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head><title>One</title></head><body>
<h1>Chapter One</h1>
<p onclick="alert(1)">Hello <b>world</b>.</p>
<script>alert('xss')</script>
<p><img src="../Images/cover.png" alt="Cover"/></p>
<p><a href="ch2.xhtml">Next chapter</a> <a href="javascript:evil()">bad</a></p>
</body></html>"""

CH2 = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Two</title></head><body>
<h1>Chapter Two</h1><p>Second chapter body.</p>
</body></html>"""


def make_epub_bytes(**overrides) -> bytes:
    files = {
        'META-INF/container.xml': CONTAINER,
        'OEBPS/content.opf': OPF,
        'OEBPS/toc.ncx': NCX,
        'OEBPS/Text/ch1.xhtml': CH1,
        'OEBPS/Text/ch2.xhtml': CH2,
        'OEBPS/Images/cover.png': b'\x89PNG\r\n\x1a\n' + b'\x00' * 32,
    }
    files.update(overrides)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _upload(c, data: bytes, name='book.epub'):
    resp = c.post('/api/upload', data={
        'file': (io.BytesIO(data), name),
    }, content_type='multipart/form-data')
    assert resp.status_code == 200, resp.data
    return resp.get_json()['id']


class TestParseBook:
    def test_parse_epub2_ncx(self):
        from core.epub_reader import parse_book
        book = parse_book(make_epub_bytes())
        assert book.title == 'Test Book'
        assert book.creator == 'Test Author'
        assert [c.title for c in book.chapters] == ['Chapter One', 'Chapter Two']
        assert book.chapters[0].href == 'OEBPS/Text/ch1.xhtml'
        assert 'OEBPS/Images/cover.png' in book.asset_paths

    def test_parse_epub3_nav_toc(self):
        from core.epub_reader import parse_book
        opf3 = OPF.replace('version="2.0"', 'version="3.0"').replace(
            '<item id="ncx" href="toc.ncx" media-type="application/x-dtbncx+xml"/>',
            '<item id="nav" href="nav.xhtml" properties="nav" media-type="application/xhtml+xml"/>')
        nav = ('<html xmlns="http://www.w3.org/1999/xhtml" '
               'xmlns:epub="http://www.idpf.org/2007/ops">'
               '<body><nav epub:type="toc"><ol>'
               '<li><a href="Text/ch1.xhtml">First</a></li>'
               '<li><a href="Text/ch2.xhtml">Second</a></li>'
               '</ol></nav></body></html>')
        book = parse_book(make_epub_bytes(**{
            'OEBPS/content.opf': opf3, 'OEBPS/nav.xhtml': nav,
            'OEBPS/toc.ncx': '<ncx/>',  # nav doc must win when no NCX item
        }))
        # NCX item removed from manifest, so titles come from the nav doc.
        assert [c.title for c in book.chapters] == ['First', 'Second']

    def test_fragment_toc_entries(self):
        """Single-file books: TOC entries share one spine doc via #fragments."""
        from core.epub_reader import parse_book
        ncx_frag = NCX.replace(
            '<content src="Text/ch1.xhtml"/>',
            '<content src="Text/ch1.xhtml#part1"/>').replace(
            '<content src="Text/ch2.xhtml"/>',
            '<content src="Text/ch1.xhtml#part2"/>')
        book = parse_book(make_epub_bytes(**{'OEBPS/toc.ncx': ncx_frag}))
        assert len(book.chapters) == 2
        assert [(t['index'], t['fragment']) for t in book.toc] == [
            (0, 'part1'), (0, 'part2')]
        assert [t['title'] for t in book.toc] == ['Chapter One', 'Chapter Two']

    def test_sanitize_preserves_div_ids(self):
        from core.epub_reader import sanitize_chapter
        html = sanitize_chapter(
            b'<div id="part 1"><p>Body text.</p></div>', 'OEBPS/Text', {}, set(),
            lambda p: '/asset/' + p)
        assert 'id="part-1"' in html and 'Body text.' in html

    def test_parse_rejects_non_epub(self):
        from core.epub_reader import parse_book, EpubError
        import pytest
        with pytest.raises(EpubError):
            parse_book(b'not a zip')
        with pytest.raises(EpubError):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('hello.txt', 'hi')
            parse_book(buf.getvalue())


class TestSanitize:
    def test_strips_script_handlers_and_bad_urls(self):
        from core.epub_reader import parse_book, sanitize_chapter
        book = parse_book(make_epub_bytes())
        html = sanitize_chapter(
            CH1.encode(), 'OEBPS/Text', book.spine_by_path, book.asset_paths,
            lambda p: f'/asset?path={p}')
        assert '<script' not in html.lower()
        assert 'onclick' not in html.lower()
        assert 'javascript:' not in html.lower()
        assert 'Hello' in html and '<b>world</b>' in html
        assert 'src="/asset?path=OEBPS/Images/cover.png"' in html
        assert 'href="#epub-chapter-1"' in html
        assert 'loading="lazy"' in html


REALISTIC_CH1 = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>Chapter 1</title>
<link rel="stylesheet" type="text/css" href="../Styles/main.css"/>
<meta name="calibre" content="1"/>
<style type="text/css">p { margin: 0; }</style>
</head>
<body>
<div class="calibre"><h2 id="chapter1">Chapter 1</h2>
<p><span class="dropcap">T</span>his is the actual story text &amp; more prose here.</p>
<p>Second paragraph with <em>emphasis</em> and a footnote reference.</p>
<blockquote><p>Quoted text from the book.</p></blockquote>
<script>alert(1)</script><p>Text after a script element.</p>
</div></body></html>"""


class TestSanitizeRealistic:
    """Real-world EPUB heads use self-closing <link>/<meta> — the drop
    counter must not get stuck discarding the chapter body."""

    def test_head_link_meta_style_do_not_eat_body(self):
        from core.epub_reader import sanitize_chapter
        html = sanitize_chapter(
            REALISTIC_CH1.encode(), 'OEBPS/Text',
            {'OEBPS/Text/ch1.xhtml': 0}, set(), lambda p: '/asset/' + p)
        assert 'actual story text' in html
        assert 'Second paragraph with' in html
        assert 'Quoted text from the book' in html
        assert 'Text after a script element' in html
        assert '<script' not in html.lower()
        assert 'margin: 0' not in html  # <style> contents dropped


class TestEpubEndpoints:
    def test_reader_page_and_meta(self, e2e_client):
        fid = _upload(e2e_client, make_epub_bytes())
        resp = e2e_client.get(f'/epub/{fid}')
        assert resp.status_code == 200
        assert b'Test Book' in resp.data
        resp = e2e_client.get(f'/api/epub/{fid}/meta')
        assert resp.status_code == 200
        meta = resp.get_json()
        assert meta['title'] == 'Test Book'
        assert meta['creator'] == 'Test Author'
        assert [c['title'] for c in meta['chapters']] == ['Chapter One', 'Chapter Two']

    def test_chapter_sanitized_and_asset(self, e2e_client):
        fid = _upload(e2e_client, make_epub_bytes())
        resp = e2e_client.get(f'/api/epub/{fid}/chapter/0')
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['title'] == 'Chapter One'
        assert '<script' not in data['html'].lower()
        assert 'onclick' not in data['html'].lower()
        assert f'/api/epub/{fid}/asset?path=OEBPS%2FImages%2Fcover.png' in data['html']
        assert '#epub-chapter-1' in data['html']

        resp = e2e_client.get(f'/api/epub/{fid}/chapter/99')
        assert resp.status_code == 404
        resp = e2e_client.get(f'/api/epub/{fid}/chapter/-1')
        assert resp.status_code == 404

        resp = e2e_client.get(f'/api/epub/{fid}/asset?path=OEBPS/Images/cover.png')
        assert resp.status_code == 200
        assert resp.mimetype == 'image/png'
        assert resp.data.startswith(b'\x89PNG')
        # Non-manifest / document paths are not servable raw.
        assert e2e_client.get(f'/api/epub/{fid}/asset?path=OEBPS/Text/ch1.xhtml').status_code == 404
        assert e2e_client.get(f'/api/epub/{fid}/asset?path=../secret').status_code == 400

    def test_prefs_round_trip_and_validation(self, e2e_client):
        fid = _upload(e2e_client, make_epub_bytes())
        resp = e2e_client.post(f'/api/epub/{fid}/prefs', json={
            'position': {'chapter': 1, 'fraction': 0.42, 'heading': 'Chapter Two'},
            'bookmarks': [{'id': 'bm1', 'chapter': 1, 'fraction': 0.5,
                           'label': 'Chapter Two', 'created_at': '2024-01-01T00:00:00Z'}],
            'settings': {'font_size': 22, 'line_height': 1.9, 'theme': 'sepia', 'width': 'wide'},
        })
        assert resp.status_code == 200
        prefs = e2e_client.get(f'/api/epub/{fid}/prefs').get_json()
        assert prefs['position']['chapter'] == 1
        assert prefs['position']['fraction'] == 0.42
        assert prefs['bookmarks'][0]['id'] == 'bm1'
        assert prefs['settings']['font_size'] == 22
        assert prefs['settings']['theme'] == 'sepia'
        # Out-of-range / invalid values are clamped / defaulted, not stored raw.
        e2e_client.post(f'/api/epub/{fid}/prefs', json={
            'settings': {'font_size': 99, 'theme': 'neon', 'width': 'huge'},
            'position': {'chapter': -3, 'fraction': 2.5},
        })
        prefs = e2e_client.get(f'/api/epub/{fid}/prefs').get_json()
        assert prefs['settings']['font_size'] == 32
        assert prefs['settings']['theme'] == 'dark'
        assert prefs['position']['fraction'] == 1.0
        # Bookmarks survive a position-only update.
        assert len(prefs['bookmarks']) == 1

    def test_bookmark_block_and_snippet_round_trip(self, e2e_client):
        fid = _upload(e2e_client, make_epub_bytes())
        resp = e2e_client.post(f'/api/epub/{fid}/prefs', json={
            'bookmarks': [{'id': 'bm-block', 'chapter': 0, 'fraction': 0.2,
                           'label': 'Chapter One', 'block_index': 3,
                           'snippet': 'This is the actual story text',
                           'created_at': '2024-01-01T00:00:00Z'}],
        })
        assert resp.status_code == 200
        bm = e2e_client.get(f'/api/epub/{fid}/prefs').get_json()['bookmarks'][0]
        assert bm['block_index'] == 3
        assert bm['snippet'] == 'This is the actual story text'
        # Oversized snippets are clamped; negative block_index kept as -1.
        e2e_client.post(f'/api/epub/{fid}/prefs', json={
            'bookmarks': [{'id': 'bm-long', 'chapter': 0, 'fraction': 0.0,
                           'label': 'x', 'block_index': -1, 'snippet': 'x' * 900}],
        })
        bm = e2e_client.get(f'/api/epub/{fid}/prefs').get_json()['bookmarks'][0]
        assert len(bm['snippet']) == 500
        assert bm['block_index'] == -1

    def test_chapter_returns_actual_body_text(self, e2e_client):
        """Regression: chapters must contain the book's prose, not just
        the banner/TOC title. Uses a Calibre-style head with <link>."""
        fid = _upload(e2e_client, make_epub_bytes(**{
            'OEBPS/Text/ch1.xhtml': REALISTIC_CH1,
        }))
        resp = e2e_client.get(f'/api/epub/{fid}/chapter/0')
        assert resp.status_code == 200
        html = resp.get_json()['html']
        assert 'actual story text' in html
        assert 'Second paragraph with' in html
        assert 'Quoted text from the book' in html
        resp = e2e_client.get(f'/api/epub/{fid}/chapter/1')
        assert 'Second chapter body.' in resp.get_json()['html']

    def test_not_found_and_bad_epub(self, e2e_client):
        assert e2e_client.get('/api/epub/99999/meta').status_code == 404
        assert e2e_client.get('/epub/99999').status_code == 404
        bad = _upload(e2e_client, b'not an epub', name='bad.epub')
        assert e2e_client.get(f'/api/epub/{bad}/meta').status_code == 422
        assert e2e_client.get(f'/epub/{bad}').status_code == 422
