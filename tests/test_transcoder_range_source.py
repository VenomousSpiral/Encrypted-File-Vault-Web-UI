from io import BytesIO
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from crypto import ChunkEncryptor, generate_master_key
from transcoder import (
    HLSSession, _RangeSourceServer, _encrypt_process_output, _is_tmpfs,
)
import transcoder


def test_range_source_serves_decrypted_byte_ranges(tmp_path):
    plaintext = bytes(range(256)) * 16
    encryptor = ChunkEncryptor(generate_master_key(), 512)
    encrypted_path = tmp_path / 'movie.enc'
    encryptor.encrypt_stream(
        BytesIO(plaintext), str(encrypted_path), len(plaintext))
    server = _RangeSourceServer()

    try:
        url = server.add(str(encrypted_path), encryptor)
        request = Request(url, headers={'Range': 'bytes=490-530'})

        with urlopen(request) as response:
            assert response.status == 206
            assert response.headers['Content-Range'] == (
                f'bytes 490-530/{len(plaintext)}')
            assert response.read() == plaintext[490:531]
    finally:
        server.close()


def test_range_source_rejects_unsatisfiable_range(tmp_path):
    plaintext = b'content'
    encryptor = ChunkEncryptor(generate_master_key(), 4)
    encrypted_path = tmp_path / 'movie.enc'
    encryptor.encrypt_stream(
        BytesIO(plaintext), str(encrypted_path), len(plaintext))
    server = _RangeSourceServer()

    try:
        url = server.add(str(encrypted_path), encryptor)
        request = Request(url, headers={'Range': 'bytes=99-100'})

        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 416
        assert error.value.headers['Content-Range'] == 'bytes */7'
    finally:
        server.close()


def test_ffmpeg_can_read_a_seekable_encrypted_range_source(tmp_path):
    ffmpeg = shutil.which('ffmpeg')
    if not ffmpeg:
        pytest.skip('ffmpeg is not installed')
    if not os.path.isdir('/dev/shm') or not _is_tmpfs('/dev/shm'):
        pytest.skip('test requires a tmpfs mount')

    with tempfile.NamedTemporaryFile(
            suffix='.mp4', dir='/dev/shm', delete=False) as source:
        source_path = source.name
    encrypted_path = tmp_path / 'source.enc'
    encryptor = ChunkEncryptor(generate_master_key(), 1024 * 1024)
    server = None
    try:
        subprocess.run(
            [
                ffmpeg, '-y', '-v', 'error',
                '-f', 'lavfi', '-i', 'color=c=black:s=64x64:d=1',
                '-c:v', 'mpeg4', '-movflags', '+faststart',
                '-f', 'mp4', source_path,
            ],
            check=True, timeout=30,
        )
        file_size = os.path.getsize(source_path)
        with open(source_path, 'rb') as source:
            encryptor.encrypt_stream(source, str(encrypted_path), file_size)

        server = _RangeSourceServer()
        source_url = server.add(str(encrypted_path), encryptor)
        subprocess.run(
            [ffmpeg, '-v', 'error', '-i', source_url, '-f', 'null', '-'],
            check=True, timeout=30,
        )
    finally:
        if server is not None:
            server.close()
        if os.path.exists(source_path):
            os.remove(source_path)


def test_completed_hls_segment_is_encrypted_before_disk_storage(tmp_path):
    if not os.path.isdir('/dev/shm') or not _is_tmpfs('/dev/shm'):
        pytest.skip('test requires a tmpfs mount')

    plaintext = os.urandom(16384)
    encryptor = ChunkEncryptor(generate_master_key(), 1024)
    temp_dir = tempfile.mkdtemp(prefix='evlt-test-', dir='/dev/shm')
    segment_dir = os.path.join(temp_dir, 'video_0')
    os.makedirs(segment_dir)
    segment_path = os.path.join(segment_dir, '00000.ts')
    with open(segment_path, 'wb') as segment:
        segment.write(plaintext)

    cache_dir = tmp_path / 'encrypted-segments'
    cache_dir.mkdir()
    session = HLSSession.__new__(HLSSession)
    session.temp_dir = temp_dir
    session._segment_stop = threading.Event()
    session._segment_lock = threading.Lock()
    session._encrypted_segments = {}
    session._segment_cache_dir = str(cache_dir)
    session._segment_error = None
    session._encryptor = encryptor
    session._procs = []

    worker = threading.Thread(target=session._encrypt_completed_segments)
    worker.start()
    try:
        deadline = time.time() + 5
        while os.path.exists(segment_path) and time.time() < deadline:
            time.sleep(0.02)

        assert not os.path.exists(segment_path)
        encrypted_path = session._encrypted_segments[segment_path]
        encrypted_bytes = open(encrypted_path, 'rb').read()
        assert plaintext not in encrypted_bytes
        assert b''.join(encryptor.decrypt_full(encrypted_path)) == plaintext
    finally:
        session._segment_stop.set()
        worker.join(timeout=5)
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_ffmpeg_output_is_encrypted_as_it_is_streamed(tmp_path):
    plaintext = os.urandom(8192)
    encryptor = ChunkEncryptor(generate_master_key(), 1024)
    encrypted_path = tmp_path / 'output.enc'
    command = [
        sys.executable, '-c',
        'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))',
        plaintext.hex(),
    ]

    size = _encrypt_process_output(
        command, encryptor, str(encrypted_path), timeout=10)

    assert size == len(plaintext)
    assert plaintext not in encrypted_path.read_bytes()
    assert b''.join(encryptor.decrypt_full(str(encrypted_path))) == plaintext


def test_hls_refuses_disk_backed_scratch_directory(monkeypatch):
    project_dir = os.path.dirname(os.path.dirname(__file__))
    if _is_tmpfs(project_dir):
        pytest.skip('workspace is on tmpfs')
    monkeypatch.setattr(transcoder.config, 'TEMP_DIR', project_dir)

    with pytest.raises(RuntimeError, match='must be on tmpfs'):
        HLSSession(1)


def test_get_session_forwards_audio_and_subtitle_options(monkeypatch):
    class FakeSession:
        def __init__(self, file_id):
            self.file_id = file_id

        def start(self, *args, **kwargs):
            self.start_args = args
            self.start_kwargs = kwargs

    monkeypatch.setattr(transcoder, 'HLSSession', FakeSession)
    monkeypatch.setattr(transcoder, '_sessions', {})
    monkeypatch.setattr(transcoder, '_cleanup_started', True)

    encryptor = object()
    callback = lambda _size: None
    cached_tracks = {2: 'cached.enc'}
    session = transcoder.get_session(
        1,
        encryptor=encryptor,
        vault_filename='movie.enc',
        preferred_audio_lang='en',
        preferred_audio_idx=1,
        preferred_subtitle_idx=3,
        cache_mode='overwrite',
        cached_tracks=cached_tracks,
        overwrite_callback=callback,
    )

    assert session.start_args == (encryptor, 'movie.enc')
    assert session.start_kwargs == {
        'preferred_audio_lang': 'en',
        'preferred_audio_idx': 1,
        'preferred_subtitle_idx': 3,
        'cache_mode': 'overwrite',
        'cached_tracks': cached_tracks,
        'overwrite_callback': callback,
    }
