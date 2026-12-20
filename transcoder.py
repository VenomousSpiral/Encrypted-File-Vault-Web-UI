"""
On-demand HLS transcoder for the Encrypted Vault (Jellyfin-style).

Architecture
────────────
  • Original encrypted file is the ONLY permanent storage.
  • When a video is played, a temporary *session* is created:
      serve encrypted byte ranges to ffprobe/FFmpeg → encrypt finished segments.
  • Plaintext source chunks and HLS segments exist only in RAM.
  • Temporary HLS segments are encrypted before being written to persistent storage.
  • Sessions auto-expire after inactivity and all temp files are wiped.
  • Downloads bypass HLS entirely — the original is streamed/decrypted.
"""

import json
import logging
import math
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import config

logger = logging.getLogger('vault.transcoder')

# ── tunables ─────────────────────────────────────────────────────────
SEGMENT_DURATION = 10          # seconds per HLS segment
SESSION_TIMEOUT  = 600         # expire after 10 min of inactivity
_CLEANUP_INTERVAL = 60         # seconds between sweep runs

# Stream codecs that can be remuxed (no re-encode) into HLS
_VIDEO_COPY_CODECS = {'h264', 'hevc', 'h265'}
_AUDIO_COPY_CODECS = {'aac'}
_BITMAP_SUB_CODECS = {'hdmv_pgs_subtitle', 'dvd_subtitle',
                      'dvb_subtitle', 'xsub'}


# ── helpers ──────────────────────────────────────────────────────────
def _ffprobe(path: str) -> dict:
    cmd = [
        config.FFPROBE_PATH, '-v', 'quiet',
        '-analyzeduration', '100000000',   # 100 s — large MKV files may have many streams
        '-probesize', '500000000',         # 500 MB — probe deep enough to identify all streams
        '-print_format', 'json',
        '-show_format', '-show_streams', path,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if r.returncode:
        detail = r.stderr[:500]
        if path.startswith('http://127.0.0.1:'):
            detail = detail.replace(path, '[range-source]')
        raise RuntimeError(f'ffprobe failed: {detail}')
    return json.loads(r.stdout)


def _is_tmpfs(path: str) -> bool:
    """Return whether *path* is on a Linux tmpfs mount."""
    try:
        target = os.path.realpath(path)
        best_mount = ''
        best_type = ''
        with open('/proc/mounts', encoding='utf-8') as mounts:
            for line in mounts:
                fields = line.split()
                if len(fields) < 3:
                    continue
                mountpoint = (fields[1].replace('\\040', ' ')
                              .replace('\\011', '\t')
                              .replace('\\134', '\\'))
                if (mountpoint == '/'
                        or target == mountpoint
                        or target.startswith(mountpoint.rstrip('/') + '/')):
                    if len(mountpoint) > len(best_mount):
                        best_mount = mountpoint
                        best_type = fields[2]
        return best_type == 'tmpfs'
    except OSError:
        return False


class _RangeRequestHandler(BaseHTTPRequestHandler):
    """Serve authenticated-by-token plaintext byte ranges over loopback only."""

    def do_HEAD(self):
        self._serve(send_body=False)

    def do_GET(self):
        self._serve(send_body=True)

    def log_message(self, _format, *_args):
        return

    def _serve(self, send_body: bool):
        token = urlsplit(self.path).path.lstrip('/')
        source = self.server.sources.get(token)
        if source is None:
            self.send_error(404)
            return
        vault_path, encryptor, file_size = source

        start, end = 0, file_size - 1
        range_header = self.headers.get('Range')
        status = 200
        if range_header:
            parsed = self._parse_range(range_header, file_size)
            if parsed is None:
                self.send_response(416)
                self.send_header('Content-Range', f'bytes */{file_size}')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            start, end = parsed
            status = 206

        length = max(0, end - start + 1)
        self.send_response(status)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header('Content-Length', str(length))
        self.send_header('Cache-Control', 'no-store')
        if status == 206:
            self.send_header(
                'Content-Range', f'bytes {start}-{end}/{file_size}')
        self.end_headers()
        if not send_body or length == 0:
            return

        try:
            for chunk in encryptor.decrypt_range(vault_path, start, end):
                self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    @staticmethod
    def _parse_range(value: str, file_size: int) -> tuple[int, int] | None:
        if file_size == 0 or not value.startswith('bytes=') or ',' in value:
            return None
        first, separator, last = value[6:].partition('-')
        if not separator:
            return None
        try:
            if not first:
                suffix_length = int(last)
                if suffix_length <= 0:
                    return None
                start = max(file_size - suffix_length, 0)
                end = file_size - 1
            else:
                start = int(first)
                end = int(last) if last else file_size - 1
        except ValueError:
            return None
        if start < 0 or start >= file_size or end < start:
            return None
        return start, min(end, file_size - 1)


class _RangeSourceServer:
    """Expose encrypted vault files as seekable, loopback-only plaintext URLs."""

    def __init__(self):
        self.sources = {}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(
            ('127.0.0.1', 0), _RangeRequestHandler)
        self._server.daemon_threads = True
        self._server.sources = self.sources
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def add(self, vault_path: str, encryptor) -> str:
        with open(vault_path, 'rb') as encrypted:
            _, file_size = encryptor.read_header(encrypted)
        token = secrets.token_urlsafe(32)
        with self._lock:
            self.sources[token] = (vault_path, encryptor, file_size)
        return f'http://127.0.0.1:{self._server.server_port}/{token}'

    def redact(self, text: str) -> str:
        with self._lock:
            for token in self.sources:
                text = text.replace(token, '[range-source]')
        return text

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


def _encrypt_process_output(command: list[str], encryptor,
                            encrypted_path: str, timeout: float) -> int:
    """Run FFmpeg with stdout encrypted directly to *encrypted_path*."""
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stderr_tail = bytearray()
    timed_out = threading.Event()

    def drain_stderr():
        while True:
            chunk = process.stderr.read(65536)
            if not chunk:
                return
            stderr_tail.extend(chunk)
            if len(stderr_tail) > 65536:
                del stderr_tail[:-65536]

    def kill_on_timeout():
        timed_out.set()
        process.kill()

    stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
    stderr_thread.start()
    timer = threading.Timer(timeout, kill_on_timeout)
    timer.start()
    try:
        output_size = encryptor.encrypt_stream(
            process.stdout, encrypted_path, None)
        process.stdout.close()
        return_code = process.wait()
        stderr_thread.join()
        if timed_out.is_set():
            raise TimeoutError('FFmpeg process timed out')
        if return_code:
            detail = stderr_tail.decode('utf-8', errors='replace')[-1000:]
            for argument in command:
                if argument.startswith('http://127.0.0.1:'):
                    detail = detail.replace(argument, '[range-source]')
            raise RuntimeError(
                f'FFmpeg exited with status {return_code}: {detail}')
        return output_size
    except Exception:
        if process.poll() is None:
            process.kill()
        process.wait()
        try:
            os.remove(encrypted_path)
        except FileNotFoundError:
            pass
        raise
    finally:
        timer.cancel()
        if process.stdout and not process.stdout.closed:
            process.stdout.close()
        if process.stderr:
            process.stderr.close()
        stderr_thread.join(timeout=2)


# ── HLS session ──────────────────────────────────────────────────────
class HLSSession:
    """On-demand HLS streaming session for a single file.

    Life-cycle
    ──────────
    1.  Created by :func:`get_session` on first player request.
    2.  Background thread serves source byte ranges → probes → spawns FFmpeg.
    3.  Completed HLS segments are encrypted to a temporary on-disk cache.
        Segment requests decrypt one segment in memory.
    4.  After *SESSION_TIMEOUT* of inactivity the session is reaped:
        FFmpeg killed, temp dir wiped.
    """

    def __init__(self, file_id: int):
        self.file_id = file_id
        _base = config.TEMP_DIR or tempfile.gettempdir()
        os.makedirs(_base, exist_ok=True)
        if not _is_tmpfs(_base):
            raise RuntimeError(
                f'HLS TEMP_DIR must be on tmpfs to avoid plaintext on disk: {_base}')
        self.temp_dir = tempfile.mkdtemp(prefix='evlt_', dir=_base)
        self.source_path = ''

        self.duration: float = 0.0
        self.segment_count: int = 0
        self.video_streams: list[dict] = []
        self.audio_streams: list[dict] = []
        self.subtitle_streams: list[dict] = []   # text-based only

        # Progress tracking for the loading overlay
        self.init_stage: str = 'starting'
        self.decrypt_progress: float = 0.0
        self.file_size: int = 0
        self.bytes_decrypted: int = 0

        self.last_access = time.time()
        self._ready = threading.Event()
        self._error: str | None = None
        self._procs: list[subprocess.Popen] = []
        self._ffmpeg_pending = 0          # count of running FFmpeg procs
        self._ffmpeg_lock = threading.Lock()
        self._segment_lock = threading.Lock()
        self._segment_stop = threading.Event()
        self._encrypted_segments: dict[str, str] = {}
        self._segment_cache_dir: str | None = None
        self._segment_thread: threading.Thread | None = None
        self._segment_error: str | None = None
        self._source_deleted = False       # set after source processing completes
        self._cleaned_up = False           # set by cleanup() — blocks post-mortem work
        self._audio_spawned: set[int] = set()  # tracks that have FFmpeg running/done
        self._audio_spawn_lock = threading.Lock()
        self._default_audio: int = 0              # track spawned during init
        self._subs_extracted = False               # set after pre-extraction done
        self._sub_cache: dict[int, bytes | None] = {}
        self._sub_lock = threading.Lock()
        self._sub_events: dict[int, threading.Event] = {}

        # Audio cache config (set by start())
        self._cache_mode: str = 'keep'
        self._cached_tracks: dict[int, str] = {}  # tidx → vault_filename
        self._cached_audio_paths: dict[int, str] = {}  # tidx → encrypted range URL
        self._encryptor = None
        self._range_source: _RangeSourceServer | None = None
        self._vault_filename: str = ''
        self._overwrite_callback = None

    # ── bookkeeping ──────────────────────────────────────────────────
    def touch(self):
        self.last_access = time.time()

    def is_ready(self) -> bool:
        return self._ready.is_set() and self._error is None

    def get_error(self) -> str | None:
        return self._error

    def wait_ready(self, timeout: float = 120) -> bool:
        """Block until init completes.  Raises on error."""
        self._ready.wait(timeout)
        if self._error:
            raise RuntimeError(self._error)
        return True

    # ── initialisation (background thread) ───────────────────────────
    def start(self, encryptor, vault_filename: str,
              preferred_audio_lang: str = '',
              preferred_audio_idx: int = -1,
              preferred_subtitle_idx: int = -1,
              cache_mode: str = 'keep',
              cached_tracks: dict[int, str] | None = None,
              overwrite_callback=None):
        self._encryptor = encryptor
        self._vault_filename = vault_filename
        self._cache_mode = cache_mode
        self._cached_tracks = cached_tracks or {}
        self._overwrite_callback = overwrite_callback
        self._segment_cache_dir = tempfile.mkdtemp(
            prefix='.hls-', dir=config.VAULT_DIR)
        self._segment_thread = threading.Thread(
            target=self._encrypt_completed_segments, daemon=True)
        self._segment_thread.start()
        threading.Thread(target=self._init,
                         args=(encryptor, vault_filename, preferred_audio_lang, preferred_audio_idx, preferred_subtitle_idx),
                         daemon=True).start()

    def _pick_default_audio(self, preferred_lang: str = '',
                            override_idx: int = -1) -> int:
        """Return the index of the best audio track.

        Priority (highest to lowest):
          1. Per-video audio track override (override_idx)
          2. Language preference match from user settings
          3. First available track (index 0)
        """
        # If a per-video override was saved, use it directly
        if override_idx >= 0 and override_idx < len(self.audio_streams):
            return int(override_idx)

        # Fall back to language-based matching from user settings
        if not preferred_lang:
            return 0
        lang = preferred_lang.lower()
        for i, s in enumerate(self.audio_streams):
            tags = s.get('tags', {})
            track_lang = (tags.get('language') or tags.get('LANGUAGE') or '').lower()
            if track_lang and (track_lang.startswith(lang) or lang.startswith(track_lang)):
                return i
        return 0  # fallback

    def _pick_default_subtitles(self, override_idx: int = -1) -> int:
        """Return the index of the best subtitle track.

        Priority (highest to lowest):
          1. Per-video subtitle track override (override_idx)
          2. First available track (index 0)
        """
        # If a per-video override was saved, use it directly
        if override_idx >= 0 and override_idx < len(self.subtitle_streams):
            return int(override_idx)
        return -1  # no default subtitle — let UI handle selection

    def _init(self, encryptor, vault_filename: str,
              preferred_audio_lang: str = '',
              override_audio_idx: int = -1,
              override_subtitle_idx: int = -1):
        try:
            vault_path = os.path.join(config.VAULT_DIR, vault_filename)

            # FFmpeg can seek through this loopback source; only requested
            # encrypted chunks are decrypted, without a plaintext source file.
            self.init_stage = 'probing'
            logger.info('[HLS %d] Opening encrypted range source…', self.file_id)
            self._range_source = _RangeSourceServer()
            self.source_path = self._range_source.add(vault_path, encryptor)
            with open(vault_path, 'rb') as encrypted:
                _, self.file_size = encryptor.read_header(encrypted)

            # Probe via HTTP byte ranges; plaintext never has to be assembled.
            self.init_stage = 'probing'
            logger.info('[HLS %d] Probing…', self.file_id)
            info = _ffprobe(self.source_path)
            streams = info.get('streams', [])
            self.duration = float(
                info.get('format', {}).get('duration', 0))
            self.segment_count = max(
                1, math.ceil(self.duration / SEGMENT_DURATION))

            self.video_streams = [
                s for s in streams if s.get('codec_type') == 'video']
            self.audio_streams = [
                s for s in streams if s.get('codec_type') == 'audio']
            self.subtitle_streams = [
                s for s in streams
                if s.get('codec_type') == 'subtitle'
                and s.get('codec_name', '') not in _BITMAP_SUB_CODECS
            ]

            if not self.video_streams:
                raise RuntimeError('No video stream found')

            logger.info(
                '[HLS %d] %dV %dA %dS – %.1fs',
                self.file_id,
                len(self.video_streams),
                len(self.audio_streams),
                len(self.subtitle_streams),
                self.duration,
            )

            # 2b. Load cached audio tracks (always use if available)
            if self._cached_tracks:
                for tidx, vault_fname in self._cached_tracks.items():
                    if tidx >= len(self.audio_streams):
                        continue
                    vp = os.path.join(config.VAULT_DIR, vault_fname)
                    try:
                        self._cached_audio_paths[tidx] = (
                            self._range_source.add(vp, encryptor))
                        logger.info('[HLS %d] Opened cached audio %d',
                                    self.file_id, tidx)
                    except Exception as e:
                        logger.warning(
                            '[HLS %d] Cache load failed for audio %d: %s',
                            self.file_id, tidx, e)

            # 3. Spawn HLS — video + preferred audio track only.
            #    Remaining audio tracks are spawned AFTER subs are extracted
            #    (handled in _on_ffmpeg_done so source is still available).
            self.init_stage = 'transcoding'
            self._spawn_hls('video', 0)
            if self.audio_streams:
                self._default_audio = self._pick_default_audio(
                    preferred_audio_lang, override_audio_idx)
                logger.info('[HLS %d] Default audio: idx=%d (override=%r, lang_pref=%r)',
                            self.file_id, self._default_audio,
                            override_audio_idx, preferred_audio_lang)
                self._spawn_audio(self._default_audio)
                logger.info('[HLS %d] Default audio track: %d (lang pref: %r)',
                            self.file_id, self._default_audio, preferred_audio_lang)

            self.init_stage = 'ready'
            self._ready.set()
            logger.info('[HLS %d] Session ready', self.file_id)

        except Exception as exc:
            logger.error('[HLS %d] Init error: %s',
                         self.file_id, exc, exc_info=True)
            self._error = str(exc)
            self._ready.set()          # unblock waiters

    # ── FFmpeg helpers ───────────────────────────────────────────────
    def _hls_dir(self, stype: str, tidx: int) -> str:
        d = os.path.join(self.temp_dir, f'{stype}_{tidx}')
        os.makedirs(d, exist_ok=True)
        return d

    def _spawn_audio(self, tidx: int):
        """Spawn FFmpeg for an audio track if not already started."""
        with self._audio_spawn_lock:
            if tidx in self._audio_spawned:
                return
            self._audio_spawned.add(tidx)
        if tidx in self._cached_audio_paths:
            self._spawn_cached_audio(tidx)
        else:
            self._spawn_hls('audio', tidx)

    def _ensure_audio(self, tidx: int):
        """Ensure an audio track's FFmpeg has been started (on-demand)."""
        if tidx in self._audio_spawned:
            return  # fast path, no lock
        if self._cleaned_up or self._source_deleted:
            return  # too late
        self._spawn_audio(tidx)

    def _spawn_remaining_audio(self, skip: int = 0):
        """Background thread: spawn all audio tracks except *skip* sequentially."""
        for i in range(len(self.audio_streams)):
            if i == skip:
                continue
            if self._cleaned_up:
                return
            self._spawn_audio(i)

    def _spawn_cached_audio(self, tidx: int):
        """Spawn FFmpeg for a cached (already-AAC) audio track — copy only."""
        d = self._hls_dir('audio', tidx)
        cache_path = self._cached_audio_paths[tidx]

        stderr_path = os.path.join(d, 'ffmpeg.log')
        stderr_file = open(stderr_path, 'w')

        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner', '-loglevel', 'warning',
            '-i', cache_path,
            '-c:a', 'copy',
            '-f', 'hls',
            '-hls_time', str(SEGMENT_DURATION),
            '-hls_playlist_type', 'vod',
            '-hls_flags', 'temp_file',
            '-hls_segment_filename', os.path.join(d, '%05d.ts'),
            os.path.join(d, 'playlist.m3u8'),
        ]
        logger.info('[HLS %d] Spawning cached audio_%d (copy)',
                    self.file_id, tidx)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)
        self._procs.append(proc)
        with self._ffmpeg_lock:
            self._ffmpeg_pending += 1
        threading.Thread(
            target=self._watch_ffmpeg,
            args=(proc, f'audio_{tidx}', stderr_path, stderr_file, d),
            daemon=True).start()

    def _spawn_hls(self, stype: str, tidx: int):
        d = self._hls_dir(stype, tidx)
        if stype == 'video':
            vc = self.video_streams[0].get('codec_name', '')
            codec_args = (
                ['-c:v', 'copy'] if vc in _VIDEO_COPY_CODECS
                else ['-c:v', 'libx265', '-preset', 'fast', '-crf', '22']
            )
            stream_args = ['-map', '0:v:0', '-an', '-sn']
        else:
            ac = self.audio_streams[tidx].get('codec_name', '')
            codec_args = (
                ['-c:a', 'copy'] if ac in _AUDIO_COPY_CODECS
                else ['-c:a', 'aac', '-b:a', '192k']
            )
            stream_args = [f'-map', f'0:a:{tidx}', '-vn', '-sn']

        # Write stderr to a file — prevents pipe deadlock AND lets us
        # see the actual error when FFmpeg fails in Docker.
        stderr_path = os.path.join(d, 'ffmpeg.log')
        stderr_file = open(stderr_path, 'w')

        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner', '-loglevel', 'warning',
            # Increased probe values + ignore attachment streams (fonts/images).
            '-analyzeduration', '100000000',   # 100 seconds
            '-probesize', '500000000',         # 500 MB
            '-ignore_unknown',                 # skip streams with unknown codec
            '-i', self.source_path,
            *stream_args, *codec_args,
            '-f', 'hls',
            '-hls_time', str(SEGMENT_DURATION),
            '-hls_playlist_type', 'vod',
            '-hls_flags', 'temp_file',
            '-hls_segment_filename', os.path.join(d, '%05d.ts'),
            os.path.join(d, 'playlist.m3u8'),
        ]
        logger.info('[HLS %d] Spawning FFmpeg %s_%d',
                    self.file_id, stype, tidx)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)
        self._procs.append(proc)
        with self._ffmpeg_lock:
            self._ffmpeg_pending += 1
        logger.info('[HLS %d] FFmpeg %s_%d started, pid=%d',
                    self.file_id, stype, tidx, proc.pid)
        threading.Thread(
            target=self._watch_ffmpeg,
            args=(proc, f'{stype}_{tidx}', stderr_path, stderr_file, d),
            daemon=True).start()

    def _watch_ffmpeg(self, proc, label, stderr_path, stderr_file, outdir):
        """Monitor FFmpeg: log progress every 30s, log errors on exit."""
        # Harmless mpegts warnings that clutter the log
        _NOISE = {'frame size not set'}
        interval = 30
        while True:
            try:
                rc = proc.wait(timeout=interval)
                # Process exited
                stderr_file.close()
                try:
                    err_text = open(stderr_path).read()
                except Exception:
                    err_text = ''
                if self._range_source is not None:
                    err_text = self._range_source.redact(err_text)
                files = os.listdir(outdir) if os.path.isdir(outdir) else []
                ts_count = sum(1 for f in files if f.endswith('.ts'))
                # Print FFmpeg log to terminal
                if err_text:
                    print(f"\n===== FFmpeg log for {label} =====\n{err_text}\n==============================\n")
                # Killed by cleanup (-9 / SIGKILL) is expected — don't ERROR
                if rc == -9 or self._cleaned_up:
                    logger.info('[HLS %d] FFmpeg %s stopped (%d segments)',
                                self.file_id, label, ts_count)
                elif rc != 0:
                    # Filter noise from stderr before logging
                    filtered = '\n'.join(
                        l for l in err_text.splitlines()
                        if not any(n in l for n in _NOISE)
                    ).strip()
                    logger.error(
                        '[HLS %d] FFmpeg %s exited code %d (%d segments)%s',
                        self.file_id, label, rc, ts_count,
                        f'. stderr: {filtered[-400:]}' if filtered else '')
                else:
                    logger.info('[HLS %d] FFmpeg %s finished OK (%d segments)',
                                self.file_id, label, ts_count)
                    # Save audio cache if applicable (save mode, non-AAC, not already cached)
                    if (label.startswith('audio_')
                            and self._cache_mode == 'save'
                            and not self._cleaned_up):
                        tidx = int(label.split('_')[1])
                        if tidx not in self._cached_audio_paths:
                            self._save_audio_cache(tidx)
                if not self._cleaned_up:
                    self._on_ffmpeg_done()
                return
            except subprocess.TimeoutExpired:
                if self._cleaned_up:
                    return
                files = os.listdir(outdir) if os.path.isdir(outdir) else []
                ts_count = sum(1 for f in files if f.endswith('.ts'))
                has_pl = 'playlist.m3u8' in files
                logger.info(
                    '[HLS %d] FFmpeg %s pid=%d still running: '
                    '%d segments, playlist=%s',
                    self.file_id, label, proc.pid, ts_count, has_pl)

    # ── source lifecycle ──────────────────────────────────────────────
    def _on_ffmpeg_done(self):
        """Called when an FFmpeg process exits.

        Phase 1 (video + default audio done): extract all subs, then
        spawn remaining audio tracks in the background.
        Phase 2 (remaining audio done): mark the range source as no longer
        needed for playback transcoding.
        """
        with self._ffmpeg_lock:
            self._ffmpeg_pending -= 1
            remaining = self._ffmpeg_pending
        if remaining > 0:
            return
        if self._cleaned_up:
            return

        if not self._subs_extracted:
            # Phase 1: subs first, then kick off remaining audio
            self._subs_extracted = True
            logger.info('[HLS %d] Initial FFmpeg done, extracting subs',
                        self.file_id)
            for i in range(len(self.subtitle_streams)):
                if i not in self._sub_cache:
                    try:
                        data = self._extract_sub_sync(i)
                        with self._sub_lock:
                            self._sub_cache[i] = data
                            evt = self._sub_events.pop(i, None)
                        if evt is not None:
                            evt.set()
                    except Exception as e:
                        logger.warning('[HLS %d] Sub %d extract failed: %s',
                                       self.file_id, i, e)
                        with self._sub_lock:
                            self._sub_cache[i] = None

            # Now spawn remaining audio tracks
            extra = [i for i in range(len(self.audio_streams))
                     if i != self._default_audio
                     and i not in self._audio_spawned]
            if extra:
                logger.info('[HLS %d] Spawning remaining audio tracks: %s',
                            self.file_id, extra)
                threading.Thread(
                    target=self._spawn_remaining_audio,
                    args=(self._default_audio,),
                    daemon=True).start()
            else:
                # No extra audio — go straight to overwrite / source cleanup
                if self._cache_mode == 'overwrite' and not self._source_deleted:
                    self._do_overwrite()
                self._delete_source()
        else:
            # Phase 2: remaining audio finished
            if self._cache_mode == 'overwrite' and not self._source_deleted:
                self._do_overwrite()
            self._delete_source()

    def _delete_source(self):
        """Mark the encrypted range source as unused by the completed jobs."""
        self._source_deleted = True

    # ── audio cache (save mode) ──────────────────────────────────────
    def _save_audio_cache(self, tidx: int):
        """Save a transcoded audio track to the encrypted vault cache."""
        ac = self.audio_streams[tidx].get('codec_name', '')
        if ac in _AUDIO_COPY_CODECS:
            return  # already AAC — nothing to cache

        # Re-encode the source track directly to encrypted output rather than
        # concatenating HLS segments into a plaintext temporary file.
        vault_fname = f'{uuid.uuid4()}.enc'
        vault_path = os.path.join(config.VAULT_DIR, vault_fname)
        vault_tmp = vault_path + '.tmp'
        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner', '-loglevel', 'error',
            '-i', self.source_path,
            '-map', f'0:a:{tidx}', '-vn', '-sn',
            '-c:a', 'aac', '-b:a', '192k',
            '-f', 'matroska', 'pipe:1',
        ]
        try:
            file_size = _encrypt_process_output(
                cmd, self._encryptor, vault_tmp, timeout=300)
            os.replace(vault_tmp, vault_path)

            # Record in DB
            from models import add_audio_cache
            add_audio_cache(self.file_id, tidx, ac, vault_fname)

            logger.info(
                '[HLS %d] Cached audio track %d (%s→AAC, %.1f MB)',
                self.file_id, tidx, ac, file_size / (1024 * 1024))
        except Exception as e:
            logger.error('[HLS %d] Failed to cache audio %d: %s',
                         self.file_id, tidx, e)
            try:
                os.remove(vault_path)
            except FileNotFoundError:
                pass
        finally:
            try:
                os.remove(vault_tmp)
            except FileNotFoundError:
                pass

    # ── overwrite mode (re-encode for browser compat) ────────────────
    def _do_overwrite(self):
        """Re-encode source → H.265 8-bit video + AAC stereo audio.

        Produces a file with better compression while maintaining quality.
        """
        if self._source_deleted or self._range_source is None:
            logger.warning('[HLS %d] Cannot overwrite: source gone',
                           self.file_id)
            return

        # Check if re-encode is needed
        vc = self.video_streams[0].get('codec_name', '') if self.video_streams else ''
        pix_fmt = self.video_streams[0].get('pix_fmt', '') if self.video_streams else ''
        non_aac = [i for i, s in enumerate(self.audio_streams)
                   if s.get('codec_name', '') not in _AUDIO_COPY_CODECS]
        needs_video = vc != 'hevc' or pix_fmt != 'yuv420p'
        if not needs_video and not non_aac:
            logger.info('[HLS %d] Already H.265/yuv420p + all AAC, skipping overwrite',
                        self.file_id)
            return

        logger.info('[HLS %d] Overwrite: re-encoding (video=%s pix_fmt=%s, %d non-AAC audio)',
                    self.file_id, vc, pix_fmt, len(non_aac))

        vault_path = os.path.join(config.VAULT_DIR, self._vault_filename)
        vault_tmp = vault_path + '.tmp'
        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner', '-loglevel', 'warning',
            # Increased probe values + ignore attachment streams (fonts/images)
            '-analyzeduration', '100000000',   # 100 seconds
            '-probesize', '500000000',         # 500 MB
            '-ignore_unknown',                 # skip streams with unknown codec
            '-i', self.source_path,
        ]
        # Build map args — use '?' suffix for optional subtitle stream to avoid
        # "Invalid stream specification" errors when no subtitles exist.
        cmd.extend(['-map', '0:v:0'])     # only first video (not cover pic)
        cmd.extend(['-map', '0:a'])      # all audio tracks
        cmd.extend(['-map', '0:s?'])     # optional subtitles (?) = error-free if none
        codec_args = [
            '-c:v', 'libx265', '-crf', '18', '-preset', 'slow',
            '-pix_fmt', 'yuv420p',
            '-c:a', 'aac', '-b:a', '192k', '-ac', '2',
        ]
        # Only add -c:s copy if subtitle streams actually exist
        if self.subtitle_streams:
            codec_args.extend(['-c:s', 'copy'])
        cmd.extend(codec_args)
        cmd.extend(['-f', 'matroska', 'pipe:1'])

        logger.info('[HLS %d] Overwrite: writing encrypted output',
                    self.file_id)
        try:
            new_size = _encrypt_process_output(
                cmd, self._encryptor, vault_tmp, timeout=7200)
            os.replace(vault_tmp, vault_path)

            logger.info('[HLS %d] Overwrite done (%.1f MB)',
                        self.file_id, new_size / (1024 * 1024))

            if self._overwrite_callback:
                try:
                    self._overwrite_callback(new_size)
                except Exception as e:
                    logger.error('[HLS %d] Overwrite callback failed: %s',
                                 self.file_id, e)
        except Exception as e:
            logger.error('[HLS %d] Overwrite failed: %s', self.file_id, e)
            try:
                os.remove(vault_tmp)
            except FileNotFoundError:
                pass

    # ── lazy subtitle extraction ─────────────────────────────────────
    def _extract_sub_sync(self, tidx: int) -> bytes | None:
        """Extract a single subtitle track, returning VTT bytes or None."""
        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner',
            '-loglevel', 'error',
            '-analyzeduration', '100000000',   # 100 seconds
            '-probesize', '500000000',         # 500 MB
            '-ignore_unknown',                 # skip unknown codec streams
            '-i', self.source_path,
            '-map', f'0:s:{tidx}',
            '-c:s', 'webvtt',
            '-f', 'webvtt', 'pipe:1',
        ]
        logger.info('[HLS %d] Extracting subtitle %d on demand',
                    self.file_id, tidx)
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        if r.returncode == 0 and r.stdout:
            return r.stdout
        if r.returncode:
            logger.warning(
                '[HLS %d] Subtitle %d failed: %s',
                self.file_id, tidx,
                r.stderr.decode('utf-8', errors='replace')[:200])
        return None

    # ── segment / track access ───────────────────────────────────────
    def get_segment(self, stype: str, tidx: int,
                    seg_idx: int, timeout: float = 30) -> bytes | None:
        """Return segment bytes, blocking until FFmpeg writes it."""
        self.touch()
        if stype == 'audio':
            self._ensure_audio(tidx)
        seg_path = os.path.join(
            self._hls_dir(stype, tidx), f'{seg_idx:05d}.ts')
        deadline = time.time() + timeout
        while True:
            with self._segment_lock:
                available = (os.path.exists(seg_path)
                             or seg_path in self._encrypted_segments)
            if available:
                break
            if self._segment_error:
                return None
            if time.time() > deadline:
                return None
            # If playlist is complete but file still absent → invalid index
            pl = os.path.join(self._hls_dir(stype, tidx), 'playlist.m3u8')
            if os.path.exists(pl):
                with open(pl) as f:
                    if '#EXT-X-ENDLIST' in f.read():
                        return None
            time.sleep(0.15)
        with self._segment_lock:
            encrypted_path = self._encrypted_segments.get(seg_path)
            if encrypted_path is None:
                with open(seg_path, 'rb') as segment:
                    return segment.read()
        return b''.join(self._encryptor.decrypt_full(encrypted_path))

    def _encrypt_completed_segments(self):
        """Move finalized HLS segments to encrypted persistent session storage."""
        while not self._segment_stop.is_set():
            try:
                for root, _dirs, files in os.walk(self.temp_dir):
                    for name in files:
                        if not name.endswith('.ts'):
                            continue
                        plain_path = os.path.join(root, name)
                        with self._segment_lock:
                            if (plain_path in self._encrypted_segments
                                    or not os.path.isfile(plain_path)):
                                continue
                            relative = os.path.relpath(
                                plain_path, self.temp_dir)
                            encrypted_path = os.path.join(
                                self._segment_cache_dir, relative + '.enc')
                            os.makedirs(
                                os.path.dirname(encrypted_path), exist_ok=True)
                            encrypted_tmp = encrypted_path + '.tmp'
                            size = os.path.getsize(plain_path)
                            try:
                                with open(plain_path, 'rb') as source:
                                    self._encryptor.encrypt_stream(
                                        source, encrypted_tmp, size)
                                os.replace(encrypted_tmp, encrypted_path)
                                self._encrypted_segments[plain_path] = (
                                    encrypted_path)
                                os.remove(plain_path)
                            except Exception:
                                try:
                                    os.remove(encrypted_tmp)
                                except FileNotFoundError:
                                    pass
                                raise
            except Exception as exc:
                self._segment_error = str(exc)
                logger.error(
                    '[HLS %d] Failed to encrypt HLS segment: %s',
                    self.file_id, exc, exc_info=True)
                for process in self._procs:
                    if process.poll() is None:
                        process.kill()
                return
            self._segment_stop.wait(0.1)

    def get_segment_durations(self, stype: str, tidx: int) -> list[float]:
        """Return segment durations — actual from playlist if complete, else estimates.

        With -hls_playlist_type vod, FFmpeg writes playlist.m3u8 only
        when fully done (not incrementally).  Re-encoding many audio tracks
        can take minutes.  We return estimated durations immediately so the
        playlist endpoint never blocks, and let get_segment() wait per-segment.
        """
        self.touch()
        if stype == 'audio':
            self._ensure_audio(tidx)
        pl = os.path.join(self._hls_dir(stype, tidx), 'playlist.m3u8')
        # Quick check: if FFmpeg already finished we have the real playlist
        if os.path.exists(pl):
            with open(pl) as f:
                content = f.read()
            if '#EXT-X-ENDLIST' in content:
                durs = []
                for line in content.splitlines():
                    if line.strip().startswith('#EXTINF:'):
                        durs.append(
                            float(line.strip().split(':')[1].split(',')[0]))
                if durs:
                    return durs
        # FFmpeg still running or playlist not written yet — return estimates
        # immediately so the playlist endpoint is served without delay.
        # get_segment() will block per-segment as they're produced.
        full = int(self.duration // SEGMENT_DURATION)
        rem = self.duration - full * SEGMENT_DURATION
        durs = [float(SEGMENT_DURATION)] * full
        if rem > 0:
            durs.append(round(rem, 6))
        return durs or [self.duration]

    def get_subtitle(self, tidx: int) -> bytes | None:
        """Return VTT data, extracting lazily on first request.

        If another thread is already extracting this track, block until
        it finishes rather than returning None (which would cause a 404
        that hls.js won't retry).
        """
        self.touch()
        # Fast path: already cached
        if tidx in self._sub_cache:
            return self._sub_cache[tidx]
        with self._sub_lock:
            # Re-check under lock
            if tidx in self._sub_cache:
                return self._sub_cache[tidx]
            # Another thread is extracting — wait for it
            if tidx in self._sub_events:
                evt = self._sub_events[tidx]
            else:
                # We're the first — create event and do the work
                evt = threading.Event()
                self._sub_events[tidx] = evt
                evt = None  # signal that *we* should extract
        if evt is not None:
            # Wait for the extracting thread to finish (up to 2 min)
            evt.wait(timeout=120)
            return self._sub_cache.get(tidx)
        # We own extraction
        try:
            data = self._extract_sub_sync(tidx)
        except Exception:
            data = None
        with self._sub_lock:
            self._sub_cache[tidx] = data
            done_evt = self._sub_events.pop(tidx, None)
        if done_evt is not None:
            done_evt.set()  # wake all waiters
        return data

    def audio_info(self) -> list[dict]:
        result = []
        for i, s in enumerate(self.audio_streams):
            tags = s.get('tags', {})
            result.append({
                'track_index': i,
                'language': (tags.get('language', '')
                             or tags.get('LANGUAGE', '') or ''),
                'label': (tags.get('title', '')
                          or tags.get('TITLE', '') or ''),
                'codec': s.get('codec_name', ''),
                'is_default': i == 0,
                'is_cached': i in self._cached_audio_paths,
            })
        return result

    def subtitle_info(self) -> list[dict]:
        # Determine which track is the per-video override (if any)
        default_sub_idx = self._pick_default_subtitles()
        result = []
        for i, s in enumerate(self.subtitle_streams):
            tags = s.get('tags', {})
            result.append({
                'track_index': i,
                'language': (tags.get('language', '')
                             or tags.get('LANGUAGE', '') or ''),
                'label': (tags.get('title', '')
                          or tags.get('TITLE', '') or ''),
                'codec': s.get('codec_name', ''),
                'is_default': i == default_sub_idx,
            })
        return result

    # ── tear-down ────────────────────────────────────────────────────
    def cleanup(self):
        self._cleaned_up = True
        for p in self._procs:
            try:
                p.kill()
                p.wait(timeout=5)
            except Exception:
                pass
        self._segment_stop.set()
        if self._segment_thread is not None:
            self._segment_thread.join(timeout=5)
        if self._range_source is not None:
            self._range_source.close()
            self._range_source = None
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        if self._segment_cache_dir is not None:
            shutil.rmtree(self._segment_cache_dir, ignore_errors=True)
        logger.info('[HLS %d] Session cleaned up', self.file_id)


# ── session manager ─────────────────────────────────────────────────
_sessions: dict[int, HLSSession] = {}
_slock = threading.Lock()
_cleanup_started = False


def get_session(file_id: int,
                encryptor=None,
                vault_filename: str | None = None,
                preferred_audio_lang: str = '',
                preferred_audio_idx: int = -1,
                preferred_subtitle_idx: int = -1,
                cache_mode: str = 'keep',
                cached_tracks: dict[int, str] | None = None,
                overwrite_callback=None) -> HLSSession | None:
    """Return an existing session, or create one if *encryptor* is given.

    Creating a new session destroys ALL other sessions first so that only
    one video is loaded in tmpfs at a time.
    """
    global _cleanup_started
    with _slock:
        if not _cleanup_started:
            threading.Thread(target=_sweep, daemon=True).start()
            _cleanup_started = True

        sess = _sessions.get(file_id)
        if sess is not None:
            sess.touch()
            return sess
        if encryptor is None or vault_filename is None:
            return None

        # Destroy all other sessions to free tmpfs
        old: list[HLSSession] = []
        for fid in list(_sessions):
            old.append(_sessions.pop(fid))
        sess = HLSSession(file_id)
        _sessions[file_id] = sess

    # Clean up outside the lock
    for s in old:
        logger.info('[HLS] Destroying session %d to free space for %d',
                    s.file_id, file_id)
        s.cleanup()

    sess.start(
        encryptor,
        vault_filename,
        preferred_audio_lang=preferred_audio_lang,
        preferred_audio_idx=preferred_audio_idx,
        preferred_subtitle_idx=preferred_subtitle_idx,
        cache_mode=cache_mode,
        cached_tracks=cached_tracks,
        overwrite_callback=overwrite_callback,
    )
    return sess


def destroy_session(file_id: int):
    """Explicitly kill a session (e.g. when the file is deleted)."""
    with _slock:
        sess = _sessions.pop(file_id, None)
    if sess:
        sess.cleanup()


def _sweep():
    """Background reaper for idle sessions."""
    while True:
        time.sleep(_CLEANUP_INTERVAL)
        now = time.time()
        expired: list[HLSSession] = []
        with _slock:
            for fid in list(_sessions):
                if now - _sessions[fid].last_access > SESSION_TIMEOUT:
                    expired.append(_sessions.pop(fid))
        for sess in expired:
            sess.cleanup()


# ── global re-encode queue ───────────────────────────────────────────
# A single worker thread processes re-encode jobs one at a time.
# Deduplication: a file_id can only appear once in the queue + active.
import queue as _queue_mod

_reencode_q: _queue_mod.Queue = _queue_mod.Queue()
_reencode_jobs: dict[str, dict] = {}   # job_id → info
_reencode_file_ids: set[int] = set()   # file_ids currently queued or running
_rj_lock = threading.Lock()
_JOB_EXPIRY = 300  # auto-remove finished jobs after 5 min
_queue_worker_started = False


def submit_reencode(encryptor, vault_filename: str, file_id: int,
                    size_callback=None, file_name: str = '') -> dict:
    """Submit a file to the global re-encode queue.

    Returns {'accepted': True/False, 'reason': ..., 'job_id': ...}
    """
    global _queue_worker_started
    with _rj_lock:
        if file_id in _reencode_file_ids:
            return {'accepted': False,
                    'reason': f'{file_name or file_id} is already queued or processing'}
        job_id = str(uuid.uuid4())[:8]
        _reencode_file_ids.add(file_id)
        _reencode_jobs[job_id] = {
            'status': 'queued',
            'file_id': file_id,
            'file_name': file_name or f'file #{file_id}',
            'started': None,
            'finished': None,
            'error': None,
        }
    _reencode_q.put({
        'job_id': job_id,
        'encryptor': encryptor,
        'vault_filename': vault_filename,
        'file_id': file_id,
        'file_name': file_name or f'file #{file_id}',
        'size_callback': size_callback,
    })
    # Start the worker thread on first submit (lazy init)
    if not _queue_worker_started:
        _queue_worker_started = True
        t = threading.Thread(target=_reencode_worker, daemon=True)
        t.start()
    return {'accepted': True, 'job_id': job_id}


def _reencode_worker():
    """Single worker thread — processes one re-encode job at a time."""
    while True:
        item = _reencode_q.get()
        try:
            _process_reencode_job(item)
        except Exception as e:
            logger.error('[RE-Q] Unexpected worker error: %s', e, exc_info=True)
        finally:
            _reencode_q.task_done()


def _finish_job(job_id: str, status: str = 'done', error: str | None = None):
    with _rj_lock:
        j = _reencode_jobs.get(job_id)
        if j:
            j['status'] = status
            j['error'] = error
            j['finished'] = time.time()
            _reencode_file_ids.discard(j['file_id'])


def get_reencode_status() -> list[dict]:
    """Return all jobs, pruning expired ones."""
    now = time.time()
    result = []
    with _rj_lock:
        expired = [jid for jid, j in _reencode_jobs.items()
                   if j['finished'] and now - j['finished'] > _JOB_EXPIRY]
        for jid in expired:
            del _reencode_jobs[jid]
        for jid, j in _reencode_jobs.items():
            result.append({'job_id': jid, **j})
    return result


def pop_finished_jobs() -> list[dict]:
    """Return and remove all finished (done/error/skipped) jobs."""
    finished = []
    with _rj_lock:
        done_ids = [jid for jid, j in _reencode_jobs.items()
                    if j['status'] in ('done', 'error', 'skipped')]
        for jid in done_ids:
            finished.append({'job_id': jid, **_reencode_jobs.pop(jid)})
    return finished


def get_queue_size() -> int:
    """Return number of jobs waiting in the queue (not including active)."""
    return _reencode_q.qsize()


def clear_finished_jobs() -> int:
    """Remove all finished (done/error/skipped) jobs. Returns count cleared."""
    with _rj_lock:
        done_ids = [jid for jid, j in _reencode_jobs.items()
                    if j['status'] in ('done', 'error', 'skipped')]
        for jid in done_ids:
            del _reencode_jobs[jid]
    return len(done_ids)


# ── re-encode job processor (called by worker thread) ────────────────
def _process_reencode_job(item: dict):
    """Run one re-encode job from the queue."""
    job_id = item['job_id']
    file_id = item['file_id']
    encryptor = item['encryptor']
    vault_filename = item['vault_filename']
    size_callback = item['size_callback']

    with _rj_lock:
        j = _reencode_jobs.get(job_id)
        if j:
            j['status'] = 'running'
            j['started'] = time.time()

    source_server = None
    vault_tmp = None
    try:
        vault_path = os.path.join(config.VAULT_DIR, vault_filename)

        # Feed FFmpeg a seekable source that decrypts only requested chunks.
        source_server = _RangeSourceServer()
        source_url = source_server.add(vault_path, encryptor)

        # 2. Probe — safeguard: skip if already correct format
        info = _ffprobe(source_url)
        streams = info.get('streams', [])
        video_streams = [s for s in streams if s.get('codec_type') == 'video']
        audio_streams = [s for s in streams if s.get('codec_type') == 'audio']

        vc = video_streams[0].get('codec_name', '') if video_streams else ''
        pix_fmt = video_streams[0].get('pix_fmt', '') if video_streams else ''
        non_aac = [i for i, s in enumerate(audio_streams)
                   if s.get('codec_name', '') not in _AUDIO_COPY_CODECS]
        needs_video = vc != 'hevc' or pix_fmt != 'yuv420p'

        if not needs_video and not non_aac:
            logger.info('[RE %d] Already H.265/yuv420p + all AAC — skipping',
                        file_id)
            _finish_job(job_id, status='skipped')
            return

        # 3. Re-encode
        vault_tmp = f'{vault_path}.{uuid.uuid4()}.tmp'
        cmd = [
            config.FFMPEG_PATH, '-y', '-hide_banner', '-loglevel', 'warning',
            # Increased probe values + ignore attachment streams (fonts/images)
            '-analyzeduration', '100000000',   # 100 seconds
            '-probesize', '500000000',         # 500 MB
            '-ignore_unknown',                 # skip streams with unknown codec
            '-i', source_url,
        ]
        # Build map args — use '?' suffix for optional subtitle stream to avoid
        # "Invalid stream specification" errors when no subtitles exist.
        cmd.extend(['-map', '0:v:0'])     # only first video (not cover pic)
        cmd.extend(['-map', '0:a'])      # all audio tracks
        cmd.extend(['-map', '0:s?'])     # optional subtitles (?) = error-free if none
        codec_args = [
            '-c:v', 'libx265', '-crf', '18', '-preset', 'slow',
            '-pix_fmt', 'yuv420p',
            '-c:a', 'aac', '-b:a', '192k', '-ac', '2',
        ]
        # Only add -c:s copy if subtitle streams actually exist
        if video_streams and any(s.get('codec_type') == 'subtitle'
                                  for s in (info.get('streams', []))):
            codec_args.extend(['-c:s', 'copy'])
        cmd.extend(codec_args)
        cmd.extend(['-f', 'matroska', 'pipe:1'])

        logger.info('[RE %d] Re-encoding (video=%s pix_fmt=%s, %d non-AAC audio)…',
                    file_id, vc, pix_fmt, len(non_aac))
        new_size = _encrypt_process_output(
            cmd, encryptor, vault_tmp, timeout=7200)

        # 4. Replace with the completed encrypted output.
        os.replace(vault_tmp, vault_path)
        vault_tmp = None
        logger.info('[RE %d] Re-encode done (%.1f MB)', file_id,
                    new_size / (1024**2))

        if size_callback:
            try:
                size_callback(new_size)
            except Exception as e:
                logger.error('[RE %d] Size callback failed: %s', file_id, e)

        # 5. Clear any audio cache for this file (now obsolete)
        from models import clear_audio_cache
        old = clear_audio_cache(file_id)
        for vf in old:
            try:
                p = os.path.join(config.VAULT_DIR, vf)
                if os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass
        if old:
            logger.info('[RE %d] Cleared %d obsolete cache entries',
                        file_id, len(old))

        _finish_job(job_id)

    except Exception as e:
        logger.error('[RE %d] Re-encode failed: %s', file_id, e,
                     exc_info=True)
        _finish_job(job_id, error=str(e))
    finally:
        if source_server is not None:
            source_server.close()
        if vault_tmp and os.path.exists(vault_tmp):
            os.remove(vault_tmp)


# ── legacy wrapper (used by HLS session _do_overwrite) ───────────────
def reencode_file(encryptor, vault_filename: str, file_id: int,
                  size_callback=None, file_name: str = ''):
    """Submit to the global queue. For backward compat."""
    result = submit_reencode(encryptor, vault_filename, file_id,
                             size_callback=size_callback,
                             file_name=file_name)
    if not result['accepted']:
        logger.info('[RE %d] Skipped (already queued): %s',
                    file_id, result['reason'])


# Backward-compat alias
overwrite_audio = reencode_file