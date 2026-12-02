#!/usr/bin/env python3
"""Synthetic Transport Qualification v1.0-min. No production operations.

Admission (external, before dispatch): dedicated public repository; zero-cost
budget; review exact commit, actors, Actions, environment and recipient pins.
Provision k1.agekey via gh secret set TRANSPORT_K1 --env transport-receiver
from stdin, then remove local K1. Keep k2.agekey in the private phone root.
Phone: GH_TOKEN in process environment (never in arguments or a receipt).
  python qualify.py phone --run RUN --sha APPROVED_SHA --script-sha256 HASH
      --recipient-k1 APPROVED_R1 --recipient-k2 APPROVED_R2
Use a single shell command (line wrap above is illustrative). All pins and run ID
must be independently approved, not copied from untrusted artifacts or logs.
After successful phone receipt, explicitly delete the environment secret and
local K2, then use the same arguments with 'finalize'. Revoke the PAT afterwards.
No operation here creates a repository, changes secrets or installs anything.
Requires Python >= 3.11, native X25519 age, trusted local binaries, adequate
free disk, a private Termux home, and a scoped, short-lived GH_TOKEN.
For failed/aborted runs, remove K1 from the environment and local test keys,
verify cleanup, and revoke the PAT externally; never retry an uncertain run.
"""
import argparse
import contextlib
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = 'efremov-aleksei-96/roamglyph-transport-qualification'
OWNER = REPO.split('/')[0]
WORKFLOW = '.github/workflows/qualification.yml'
ENVIRONMENT = 'transport-receiver'
SIZES = {'X1': 1024, 'X2': 64 * 1024 * 1024}
MAX_ZIP = 68 * 1024 * 1024
MAX_JSON = 2 * 1024 * 1024
MAX_CENTRAL_DIRECTORY = 65536
MAX_LOG = 16 * 1024 * 1024
BLOCK = 65536
MARKER = b'RG-TQ-v1-SYNTHETIC-PLAINTEXT:'
AGE_MAGIC = b'age-encryption.org/v1\n'
SECRET_MARKER = b'AGE-SECRET-KEY-1'
TOKEN_PATTERN = re.compile(rb'(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})')
HEX64 = re.compile(r'[0-9a-f]{64}')
HEX40 = re.compile(r'[0-9a-f]{40}')
RECIPIENT = re.compile(r'age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}')


class Reject(Exception):
    pass


def require(ok, code):
    if not ok:
        raise Reject(code)


def passed(code, detail=''):
    print('PASS ' + code + (' ' + detail if detail else ''), flush=True)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def payload_blocks(label):
    # Independently regenerate the reference; never trust a hash in the ZIP.
    n = SIZES[label]
    for offset in range(0, n, BLOCK):
        length = min(BLOCK, n - offset)
        prefix = MARKER + label.encode() + b':'
        yield prefix + hashlib.shake_256(prefix + str(offset).encode()).digest(length - len(prefix))


def expected(label):
    h = hashlib.sha256()
    for block in payload_blocks(label):
        h.update(block)
    return h.hexdigest()


def reference(label, path):
    with path.open('xb') as f:
        for block in payload_blocks(label):
            f.write(block)
    verify_plain(path, label)


def verify_plain(path, label):
    require(path.stat().st_size == SIZES[label], 'PLAIN_SIZE')
    require(sha(path) == expected(label), 'PLAIN_DIGEST')


def private_root(phone):
    root = (Path.home() / '.rg-transport-qualification' if phone else
            Path(os.environ['RUNNER_TEMP']) / 'rg-transport-qualification')
    root.mkdir(mode=0o700, exist_ok=True)
    st = root.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o700, 'PRIVATE_ROOT')
    return root


def remove_dir(path):
    if path.exists() or path.is_symlink():
        require(not path.is_symlink() and path.is_dir(), 'SCRATCH_TYPE')
        require(shutil.rmtree.avoids_symlink_attacks, 'SAFE_RMTREE_REQUIRED')
        shutil.rmtree(path)


@contextlib.contextmanager
def locked(root):
    fd = os.open(root / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o600, 'LOCK_TYPE')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def scratch(root):
    work = root / 'work'
    remove_dir(work)  # Only this dedicated, locked scratch directory.
    work.mkdir(mode=0o700)
    try:
        yield work
    finally:
        remove_dir(work)


def private_key(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
            and 0 < st.st_size <= 4096, 'IDENTITY_FILE')


def child_env(work):
    return {'PATH': os.environ['PATH'], 'HOME': str(work), 'TMPDIR': str(work), 'LANG': 'C'}


def small_command(args, work):
    p = subprocess.run(args, env=child_env(work), stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    require(p.returncode == 0 and len(p.stdout) <= 4096, 'TOOL_EXIT')
    return p.stdout.decode('ascii').strip()


def public_key(identity, work):
    private_key(identity)
    key = small_command(['age-keygen', '-y', str(identity)], work)
    require(RECIPIENT.fullmatch(key), 'RECIPIENT_FORMAT')
    return key


def check_cipher(path, label):
    require(0 < path.stat().st_size <= SIZES[label] + BLOCK, 'CIPHER_LIMIT')
    # Only the native age v1 format, exactly one X25519 recipient stanza.
    with path.open('rb') as f:
        header = f.read(8192)
    require(header.startswith(AGE_MAGIC), 'CIPHER_MAGIC')
    end = header.find(b'\n--- ')
    require(end > 0, 'CIPHER_HEADER')
    stanzas = [line for line in header[:end].splitlines() if line.startswith(b'-> ')]
    require(len(stanzas) == 1 and stanzas[0].startswith(b'-> X25519 '), 'CIPHER_RECIPIENT_COUNT')


@contextlib.contextmanager
def fresh_file(path):
    # Do not unlink a pre-existing file when exclusive creation fails.
    f = path.open('xb')
    try:
        with f:
            yield f
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def age_output(args, dest, limit, work, interrupt=False):
    deadline = time.monotonic() + 120
    with fresh_file(dest) as out:
        p = subprocess.Popen(args, env=child_env(work), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            count = 0
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0 and sel.select(remaining), 'AGE_TIMEOUT')
                    data = os.read(p.stdout.fileno(), min(BLOCK, limit - count + 1))
                    if not data:
                        break
                    count += len(data)
                    require(count <= limit, 'AGE_OUTPUT_LIMIT')
                    out.write(data)
                    if interrupt:
                        require(p.poll() is None, 'INTERRUPT_NOT_EXERCISED')
                        p.kill()
                        p.wait(timeout=10)
                        raise Reject('DECRYPT_INTERRUPTED')
            require(p.wait(timeout=max(0.1, deadline - time.monotonic())) == 0, 'AGE_EXIT')
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)
            p.stdout.close()


def encrypt(source, cipher, recipient, label, work):
    require(RECIPIENT.fullmatch(recipient), 'RECIPIENT_FORMAT')
    age_output(['age', '-r', recipient, str(source)], cipher, SIZES[label] + BLOCK, work)
    try:
        check_cipher(cipher, label)
    except BaseException:
        cipher.unlink(missing_ok=True)
        raise


def decrypt(cipher, dest, identity, label, work, interrupt=False):
    check_cipher(cipher, label)
    private_key(identity)
    # Output only exists after exclusive creation; failed age_output cleans itself.
    age_output(['age', '-d', '-i', str(identity), str(cipher)], dest, SIZES[label], work, interrupt)
    try:
        verify_plain(dest, label)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def api_open(path):
    token = os.environ.get('GH_TOKEN', '')
    require(token and '\n' not in token and '\r' not in token, 'TOKEN_REQUIRED')
    require(path == '' or (path.startswith('/') and not path.startswith('//')), 'API_PATH')
    req = urllib.request.Request('https://api.github.com/repos/' + REPO + path,
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'rg-transport-qualification'})
    return HTTP.open(req, timeout=30)


def copy_stream(src, out, limit, interrupt=False):
    total = 0
    deadline = time.monotonic() + 180
    while True:
        require(time.monotonic() < deadline, 'TRANSFER_TIMEOUT')
        data = src.read1(min(16 if interrupt else BLOCK, limit - total + 1))
        if not data:
            break
        total += len(data)
        require(total <= limit, 'TRANSFER_LIMIT')
        out.write(data)
        if interrupt:
            raise Reject('DOWNLOAD_INTERRUPTED')
    return total


def api_json(path):
    with api_open(path) as response:
        require(response.status == 200, 'API_STATUS')
        data = response.read(MAX_JSON + 1)
    require(len(data) <= MAX_JSON, 'JSON_LIMIT')
    return json.loads(data)


def download(path, dest, limit, interrupt=False):
    # The authenticated request must return a redirect. Never forward the PAT
    # to the signed storage URL and never log that URL or response headers.
    try:
        with api_open(path):
            raise Reject('DOWNLOAD_REDIRECT_REQUIRED')
    except urllib.error.HTTPError as exc:
        try:
            require(exc.code == 302, 'DOWNLOAD_STATUS')
            location = exc.headers.get('Location', '')
        finally:
            exc.close()
    parsed = urllib.parse.urlsplit(location)
    require(parsed.scheme == 'https' and parsed.hostname and not parsed.username
            and not parsed.password and not parsed.fragment and parsed.port in (None, 443), 'DOWNLOAD_URL')
    request = urllib.request.Request(location, headers={'User-Agent': 'rg-transport-qualification'})
    with HTTP.open(request, timeout=30) as response:
        require(response.status == 200, 'DOWNLOAD_STATUS')
        with fresh_file(dest) as out:
            copy_stream(response, out, limit, interrupt)


def artifact_name(stage, label, run):
    return f'{stage}-{label}-{run}-1'


def verify_run(info, run, revision, repo_id, completed):
    require(info['id'] == run and info['run_attempt'] == 1, 'RUN_ID_ATTEMPT')
    require(info['head_sha'] == revision and info['head_branch'] == 'main'
            and info['event'] == 'workflow_dispatch', 'RUN_SOURCE')
    require(info['repository']['id'] == repo_id and info['head_repository']['id'] == repo_id,
            'RUN_REPOSITORY')
    require(info['actor']['login'] == OWNER and info['triggering_actor']['login'] == OWNER, 'RUN_ACTOR')
    require(info['path'] in (WORKFLOW, WORKFLOW + '@refs/heads/main'), 'RUN_WORKFLOW')
    if completed:
        require(info['status'] == 'completed' and info['conclusion'] == 'success', 'RUN_CONCLUSION')


def context(run, revision, completed):
    require(type(run) is int and run > 0 and HEX40.fullmatch(revision), 'INPUT_CONTEXT')
    repo = api_json('')
    require(repo['full_name'] == REPO and repo['private'] is False and not repo['fork'], 'REPOSITORY_SCOPE')
    info = api_json(f'/actions/runs/{run}')
    verify_run(info, run, revision, repo['id'], completed)
    return repo['id'], info


def validate_artifact(meta, artifact_id, stage, label, run, revision, repo_id):
    require(meta['id'] == artifact_id and type(artifact_id) is int and artifact_id > 0, 'ARTIFACT_ID')
    require(meta['name'] == artifact_name(stage, label, run), 'ARTIFACT_NAME')
    wr = meta['workflow_run']
    require(wr['id'] == run, 'ARTIFACT_RUN')
    require(wr['repository_id'] == repo_id and wr['head_repository_id'] == repo_id
            and wr['head_branch'] == 'main' and wr['head_sha'] == revision, 'ARTIFACT_SOURCE')
    require(meta['expired'] is False and 0 < meta['size_in_bytes'] <= MAX_ZIP, 'ARTIFACT_SIZE_EXPIRY')
    digest = meta['digest']
    require(isinstance(digest, str) and digest.startswith('sha256:')
            and HEX64.fullmatch(digest[7:]), 'ARTIFACT_DIGEST_FORMAT')
    return digest[7:]


def verify_claim(trusted, claimed):
    require(HEX64.fullmatch(trusted) and trusted == claimed, 'DIGEST_CLAIM')


def zip_directory(archive):
    # Bound memory before zipfile allocates central directory entries.
    # The four small, single-file transport ZIPs need neither comments nor ZIP64.
    size = archive.stat().st_size
    require(size >= 22, 'ZIP_DIRECTORY')
    with archive.open('rb') as f:
        f.seek(max(0, size - 42))
        tail = f.read(42)
    require(tail[-22:-18] == b'PK\x05\x06', 'ZIP_DIRECTORY')
    require(tail[-42:-38] != b'PK\x06\x07', 'ZIP64_UNSUPPORTED')
    _, disk, start_disk, disk_entries, entries, length, offset, comment = struct.unpack(
        '<4s4H2IH', tail[-22:])
    require(disk == start_disk == comment == 0 and disk_entries == entries, 'ZIP_DIRECTORY')
    require(entries == 1, 'ZIP_ENTRIES')
    require(46 <= length <= MAX_CENTRAL_DIRECTORY and offset + length == size - 22,
            'ZIP_DIRECTORY')


def unpack(archive, dest, digest, label):
    require(0 < archive.stat().st_size <= MAX_ZIP, 'ZIP_LIMIT')
    require(sha(archive) == digest, 'ZIP_DIGEST')
    zip_directory(archive)
    # Bounded plaintext/key-marker scan of actual archive bytes, not a proof
    # of absence of arbitrary concealed/encoded material.
    with archive.open('rb') as src:
        tail = b''
        while block := src.read(BLOCK):
            data = tail + block
            require(MARKER not in data and SECRET_MARKER not in data
                    and not TOKEN_PATTERN.search(data), 'ARCHIVE_DISCLOSURE')
            tail = data[-128:]
    with zipfile.ZipFile(archive) as z:
        require(not z.comment, 'ZIP_COMMENT')
        entries = z.infolist()
        require(len(entries) == 1, 'ZIP_ENTRIES')
        entry = entries[0]
        require(entry.filename == 'payload.age' and not entry.is_dir(), 'ZIP_NAME')
        require(entry.header_offset == 0, 'ZIP_PREFIX')
        require(not entry.comment, 'ZIP_COMMENT')
        require(stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                and not entry.flag_bits & 1, 'ZIP_TYPE')
        require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), 'ZIP_METHOD')
        limit = SIZES[label] + BLOCK
        require(0 < entry.file_size <= limit, 'ZIP_PAYLOAD_LIMIT')
        with z.open(entry) as src, fresh_file(dest) as out:
            count = copy_stream(src, out, limit)
            require(count == entry.file_size, 'ZIP_PAYLOAD_SIZE')
    try:
        check_cipher(dest, label)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def artifact_list(run, stages):
    result = api_json(f'/actions/runs/{run}/artifacts?per_page=100')
    items = result['artifacts']
    names = {artifact_name(s, label, run) for s in stages for label in SIZES}
    require(result['total_count'] == len(items) == len(names)
            and {m['name'] for m in items} == names
            and len({m['id'] for m in items}) == len(items), 'ARTIFACT_SET')
    return {m['name']: m for m in items}


def receive(stage, label, run, revision, repo_id, artifact_id, work, claimed=None):
    meta = api_json(f'/actions/artifacts/{artifact_id}')
    digest = validate_artifact(meta, artifact_id, stage, label, run, revision, repo_id)
    if claimed is not None:
        verify_claim(digest, claimed)
    archive = work / (label + '.zip')
    cipher = work / (label + '.age')
    endpoint = f'/actions/artifacts/{artifact_id}/zip'
    download(endpoint, archive, MAX_ZIP)
    require(archive.stat().st_size == meta['size_in_bytes'], 'ARCHIVE_SIZE')
    unpack(archive, cipher, digest, label)
    print(f'EVIDENCE {stage} {label} run={run} artifact={artifact_id} zip_bytes={archive.stat().st_size} zip_sha256={digest} plain_bytes={SIZES[label]} expected_sha256={expected(label)}', flush=True)
    return meta, archive, cipher


def rejects(code, operation, absent=None):
    try:
        operation()
    except Reject as exc:
        require(str(exc) == code, 'WRONG_REJECTION')
        if absent is not None:
            require(not absent.exists() and not absent.is_symlink(), 'PARTIAL_REMAINS')
        return
    raise Reject('UNEXPECTED_ACCEPTANCE')


def wrong_key(work):
    path = work / 'wrong.agekey'
    small_command(['age-keygen', '-o', str(path)], work)
    private_key(path)
    return path


def negative_small(stage, run, revision, repo_id, meta, archive, cipher, identity, recipient, work, info):
    out = work / 'negative.out'
    wrong = wrong_key(work)
    require(public_key(wrong, work) != recipient, 'WRONG_KEY_NOT_DISTINCT')
    rejects('AGE_EXIT', lambda: decrypt(cipher, out, wrong, 'X1', work), out)
    passed('Q04', stage)
    bad = work / 'bad.age'
    raw = cipher.read_bytes()
    bad.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    rejects('AGE_EXIT', lambda: decrypt(bad, out, identity, 'X1', work), out)
    passed('Q05', stage)
    bad.write_bytes(raw[:-1])
    rejects('AGE_EXIT', lambda: decrypt(bad, out, identity, 'X1', work), out)
    passed('Q06', stage)
    other = work / 'other'
    other.write_bytes(b'!' * SIZES['X1'])
    bad.unlink()
    encrypt(other, bad, recipient, 'X1', work)
    rejects('PLAIN_DIGEST', lambda: decrypt(bad, out, identity, 'X1', work), out)
    passed('Q07', stage)
    digest = meta['digest'][7:]
    altered = work / 'altered.zip'
    altered.write_bytes(archive.read_bytes() + b'!')
    rejects('ZIP_DIGEST', lambda: unpack(altered, out, digest, 'X1'), out)
    fake_digest = '0' * 64 if digest != '0' * 64 else '1' * 64
    rejects('DIGEST_CLAIM', lambda: verify_claim(digest, fake_digest))
    # Even a replacement ZIP with its own internally consistent hash cannot
    # replace the authenticated digest or the independently generated plaintext.
    rejects('DIGEST_CLAIM', lambda: verify_claim(digest, sha(altered)))
    passed('Q08', stage)
    replay = copy.deepcopy(meta)
    replay['workflow_run']['id'] = run + 1
    rejects('ARTIFACT_RUN', lambda: validate_artifact(replay, meta['id'], stage, 'X1', run, revision, repo_id))
    replay = copy.deepcopy(meta)
    replay['name'] = artifact_name(stage, 'X1', run).removesuffix('-1') + '-2'
    rejects('ARTIFACT_NAME', lambda: validate_artifact(replay, meta['id'], stage, 'X1', run, revision, repo_id))
    previous = copy.deepcopy(info)
    previous['run_attempt'] = 2
    rejects('RUN_ID_ATTEMPT', lambda: verify_run(previous, run, revision, repo_id, False))
    passed('Q09', stage + ' metadata negative controls')
    partial = work / 'partial.zip'
    rejects('DOWNLOAD_INTERRUPTED', lambda: download(f"/actions/artifacts/{meta['id']}/zip", partial, MAX_ZIP, True), partial)
    passed('Q10_DOWNLOAD', stage)
    fixture = work / 'fixture.zip'
    def zip_test(entries, code):
        with zipfile.ZipFile(fixture, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for name, content in entries:
                z.writestr(name, content)
        rejects(code, lambda: unpack(fixture, out, sha(fixture), 'X1'), out)
    zip_test([('payload.age', raw), ('extra', b'x')], 'ZIP_ENTRIES')
    # Duplicate name is deliberately malformed; suppress only this test warning.
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        zip_test([('payload.age', raw), ('payload.age', raw)], 'ZIP_ENTRIES')
    zip_test([('../payload.age', raw)], 'ZIP_NAME')
    zip_test([('/payload.age', raw)], 'ZIP_NAME')
    link = zipfile.ZipInfo('payload.age')
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    zip_test([(link, b'outside')], 'ZIP_TYPE')
    zip_test([('payload.age', b'!' * (SIZES['X1'] + BLOCK + 1))], 'ZIP_PAYLOAD_LIMIT')
    # Invalid central-directory length must be rejected before ZIP parsing.
    with zipfile.ZipFile(fixture, 'w') as z:
        z.writestr('payload.age', raw)
    malformed = bytearray(fixture.read_bytes())
    struct.pack_into('<I', malformed, len(malformed) - 10, MAX_CENTRAL_DIRECTORY + 1)
    fixture.write_bytes(malformed)
    rejects('ZIP_DIRECTORY', lambda: unpack(fixture, out, sha(fixture), 'X1'), out)
    with fixture.open('wb') as f:
        f.truncate(MAX_ZIP + 1)
    rejects('ZIP_LIMIT', lambda: unpack(fixture, out, digest, 'X1'), out)
    passed('Q11', stage)


def runner_context():
    run = int(os.environ['GITHUB_RUN_ID'])
    revision = os.environ['EXPECTED_SHA']
    require(run > 0 and HEX40.fullmatch(revision) and os.environ.get('RUNNER_DEBUG') != '1',
            'RUNNER_PREFLIGHT')
    require(os.environ['GITHUB_REPOSITORY'] == REPO and os.environ['GITHUB_REF'] == 'refs/heads/main'
            and os.environ['GITHUB_EVENT_NAME'] == 'workflow_dispatch'
            and os.environ['GITHUB_ACTOR'] == OWNER and os.environ['GITHUB_RUN_ATTEMPT'] == '1'
            and os.environ['GITHUB_SHA'] == revision and os.environ['GITHUB_WORKFLOW_SHA'] == revision,
            'RUNNER_ADMISSION')
    return run, revision


def stage_dir(root, label):
    directory = root / 'out' / label
    directory.mkdir(parents=True, mode=0o700)
    return directory / 'payload.age'


def runner(mode, root, work):
    run, revision = runner_context()
    r1, r2 = os.environ['RECIPIENT_K1'], os.environ['RECIPIENT_K2']
    require(RECIPIENT.fullmatch(r1) and RECIPIENT.fullmatch(r2) and r1 != r2, 'RECIPIENT_PINS')
    print('EVIDENCE age=' + small_command(['age', '--version'], work) + ' python=' + sys.version.split()[0]
          + ' script_sha256=' + sha(Path(__file__)), flush=True)
    print(f'EVIDENCE recipients k1={r1} k2={r2}', flush=True)
    remove_dir(root / 'out')
    if mode == 'build':
        require('TRANSPORT_K1' not in os.environ, 'BUILD_SECRET_PRESENT')
        for label in SIZES:
            source = work / (label + '.plain')
            reference(label, source)
            encrypt(source, stage_dir(root, label), r1, label, work)
            source.unlink()
            print(f'EVIDENCE build {label} bytes={SIZES[label]} expected_sha256={expected(label)}', flush=True)
        return
    key = work / 'k1.agekey'
    value = os.environ.pop('TRANSPORT_K1', '')
    require(0 < len(value) <= 4096, 'K1_MISSING')
    with key.open('x', encoding='ascii') as f:
        f.write(value.rstrip('\n') + '\n')
    del value
    require(public_key(key, work) == r1, 'K1_PIN')
    repo_id, info = context(run, revision, False)
    ids = artifact_list(run, ('intermediate',))
    for label in SIZES:
        artifact_id = int(os.environ['ID_' + label])
        listed = ids[artifact_name('intermediate', label, run)]
        require(listed['id'] == artifact_id, 'UPLOAD_ID')
        listed_digest = validate_artifact(listed, artifact_id, 'intermediate', label, run, revision, repo_id)
        verify_claim(listed_digest, os.environ['DIGEST_' + label])
        meta, archive, cipher = receive('intermediate', label, run, revision, repo_id, artifact_id,
                                         work, os.environ['DIGEST_' + label])
        require(meta['size_in_bytes'] == listed['size_in_bytes'], 'ARTIFACT_LIST_SIZE')
        plain = work / (label + '.plain')
        decrypt(cipher, plain, key, label, work)
        print(f'VERIFIED intermediate {label} plain_sha256={sha(plain)} plain_bytes={plain.stat().st_size}', flush=True)
        if label == 'X1':
            negative_small('intermediate', run, revision, repo_id, meta, archive, cipher, key, r1, work, info)
            passed('Q01', 'intermediate X1')
        else:
            out = work / 'interrupted.out'
            rejects('DECRYPT_INTERRUPTED', lambda: decrypt(cipher, out, key, label, work, True), out)
            passed('Q10_DECRYPT', 'intermediate')
            passed('Q01', 'intermediate X2')
        encrypt(plain, stage_dir(root, label), r2, label, work)
        plain.unlink()
        archive.unlink()
        cipher.unlink()
    key.unlink()


def scan_logs(run, revision, work, evidence, script_digest, r1, r2):
    data = api_json(f'/actions/runs/{run}/attempts/1/jobs?per_page=100')
    jobs = data['jobs']
    require(data['total_count'] == len(jobs) == 2 and {j['name'] for j in jobs} == {'Build', 'Receive'}, 'JOB_SET')
    token = os.environ['GH_TOKEN'].encode()
    scanned = []
    # GitHub emits timestamp-prefixed job log lines. Require exact emitted
    # messages, not substring matches, command echoes or quoted diagnostics.
    timestamp = re.compile(rb'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ')
    for job in jobs:
        require(job['run_id'] == run and job['head_sha'] == revision
                and job['status'] == 'completed' and job['conclusion'] == 'success', 'JOB_PROVENANCE')
        path = work / (str(job['id']) + '.log')
        download(f"/actions/jobs/{job['id']}/logs", path, MAX_LOG)
        raw = path.read_bytes()
        require(raw and MARKER not in raw and token not in raw
                and SECRET_MARKER not in raw and not TOKEN_PATTERN.search(raw), 'LOG_DISCLOSURE')
        lines = [timestamp.sub(b'', line, count=1) for line in raw.splitlines()
                 if timestamp.match(line)]
        def exact(message, code):
            require(lines.count(message.encode()) == 1, code)
        names = (('Checkout exact approved source', 'Install distribution age package',
                  'Generate synthetic data and encrypt', 'Upload intermediate X1 ciphertext only',
                  'Upload intermediate X2 ciphertext only', 'Clean runner staging')
                 if job['name'] == 'Build' else
                 ('Checkout exact approved synthetic source', 'Install distribution age package',
                  'Receive, verify, test and encrypt for phone', 'Upload delivery X1 ciphertext only',
                  'Upload delivery X2 ciphertext only', 'Clean runner staging'))
        for name in names:
            steps = [step for step in job['steps'] if step['name'] == name]
            require(len(steps) == 1 and steps[0]['status'] == 'completed'
                    and steps[0]['conclusion'] == 'success', 'JOB_STEP_EVIDENCE')
        exact('PASS RUNNER_CLEANUP', 'RUNNER_CLEANUP_EVIDENCE')
        versions = [line.decode('ascii') for line in lines
                    if re.fullmatch(rb'EVIDENCE age=[A-Za-z0-9.+_-]+ python=[A-Za-z0-9.+_-]+ script_sha256='
                                    + script_digest.encode(), line)]
        require(len(versions) == 1, 'RUNNER_SCRIPT_PIN')
        exact(f'EVIDENCE recipients k1={r1} k2={r2}', 'RUNNER_RECIPIENT_PINS')
        if job['name'] == 'Receive':
            for code in ('Q04', 'Q05', 'Q06', 'Q07', 'Q08', 'Q09', 'Q10_DOWNLOAD', 'Q10_DECRYPT', 'Q11'):
                exact(f'PASS {code} intermediate' + (' metadata negative controls' if code == 'Q09' else ''),
                      'NEGATIVE_EVIDENCE')
            for label in SIZES:
                exact(f'PASS Q01 intermediate {label}', 'POSITIVE_EVIDENCE')
                exact(f'VERIFIED intermediate {label} plain_sha256={expected(label)} plain_bytes={SIZES[label]}', 'PLAIN_EVIDENCE')
            for e in evidence:
                if e['stage'] == 'intermediate':
                    line = (f"EVIDENCE intermediate {e['label']} run={run} artifact={e['id']} "
                            f"zip_bytes={e['zip_bytes']} zip_sha256={e['zip_sha256']} "
                            f"plain_bytes={e['plain_bytes']} expected_sha256={e['plain_sha256']}")
                    exact(line, 'INTERMEDIATE_ARCHIVE_EVIDENCE')
        scanned.append({'id': job['id'], 'name': job['name'], 'log_sha256': sha(path),
                        'tools_and_source': versions[0]})
        path.unlink()
        print(f'EVIDENCE job={job["id"]} log_scan=PASS (bounded, visible logs only)', flush=True)
    passed('Q12', 'four ciphertext-only archives checked by receivers; visible log scan')
    return scanned


def phone_platform(work):
    # A local platform guard, not device attestation; do not collect serial/IMEI.
    prefix = Path(os.environ.get('PREFIX', '/nonexistent')).resolve()
    expected_prefix = Path('/data/data/com.termux/files/usr').resolve()
    require(prefix == expected_prefix and Path.home().resolve() == prefix.parent / 'home'
            and Path('/system/bin/getprop').is_file(), 'TERMUX_REQUIRED')
    sdk = small_command(['/system/bin/getprop', 'ro.build.version.sdk'], work)
    require(sdk.isdigit() and int(sdk) >= 29, 'ANDROID_API')
    return {'android_api': int(sdk), 'platform': 'Termux'}


def phone(args, root, work):
    require(not (root / 'receipt.json').exists() and not (root / 'receipt.json').is_symlink(), 'RECEIPT_EXISTS')
    require(not (root / 'k1.agekey').exists() and not (root / 'k1.agekey').is_symlink(), 'LOCAL_K1_REMAINS')
    tools = phone_platform(work)
    key = root / 'k2.agekey'
    r2 = public_key(key, work)
    require(r2 == args.recipient_k2, 'PHONE_RECIPIENT_PIN')
    repo_id, info = context(args.run, args.sha, True)
    ids = artifact_list(args.run, ('intermediate', 'delivery'))
    evidence = []
    tools.update({'age': small_command(['age', '--version'], work), 'python': sys.version.split()[0]})
    print('EVIDENCE ' + json.dumps(tools, sort_keys=True) + ' script_sha256=' + args.script_sha256, flush=True)
    for stage in ('intermediate', 'delivery'):
        for label in SIZES:
            listed = ids[artifact_name(stage, label, args.run)]
            aid = listed['id']
            digest = validate_artifact(listed, aid, stage, label, args.run, args.sha, repo_id)
            if stage == 'intermediate':
                # The receiving runner already downloaded and inspected this ZIP.
                # Cross-check its exact evidence against authenticated API metadata
                # below; do not download a redundant 64 MiB to the phone.
                meta = api_json(f'/actions/artifacts/{aid}')
                verify_claim(validate_artifact(meta, aid, stage, label, args.run, args.sha, repo_id), digest)
                require(meta['size_in_bytes'] == listed['size_in_bytes'], 'ARTIFACT_LIST_SIZE')
            else:
                meta, archive, cipher = receive(stage, label, args.run, args.sha, repo_id, aid, work, digest)
                require(meta['size_in_bytes'] == listed['size_in_bytes'], 'ARTIFACT_LIST_SIZE')
                plain = work / (label + '.plain')
                decrypt(cipher, plain, key, label, work)
                print(f'VERIFIED delivery {label} plain_sha256={sha(plain)} plain_bytes={plain.stat().st_size}', flush=True)
                if label == 'X1':
                    negative_small(stage, args.run, args.sha, repo_id, meta, archive, cipher, key, r2, work, info)
                    passed('Q02', 'Termux X1')
                else:
                    out = work / 'interrupted.out'
                    rejects('DECRYPT_INTERRUPTED', lambda: decrypt(cipher, out, key, label, work, True), out)
                    passed('Q10_DECRYPT', 'delivery')
                    passed('Q03', 'Termux X2')
                plain.unlink()
                archive.unlink()
                cipher.unlink()
            evidence.append({'stage': stage, 'label': label, 'id': aid,
                             'zip_sha256': digest, 'zip_bytes': meta['size_in_bytes'],
                             'plain_sha256': expected(label), 'plain_bytes': SIZES[label]})
    jobs = scan_logs(args.run, args.sha, work, evidence, args.script_sha256, args.recipient_k1, args.recipient_k2)
    # Recheck after all downloads and log checks; a rerun invalidates evidence.
    context(args.run, args.sha, True)
    return {'repository': REPO, 'run': args.run, 'attempt': 1, 'sha': args.sha,
            'script_sha256': args.script_sha256, 'artifacts': evidence, 'jobs': jobs,
            'phone_tools': tools, 'recipient_k1': args.recipient_k1, 'recipient_k2': r2, 'tests': 'Q01-Q12_PASS_Q13_PENDING'}


def save_receipt(root, data):
    temp = root / 'receipt.tmp'
    # A SIGKILL can leave only this known staging file. No unrelated cleanup.
    if temp.exists() or temp.is_symlink():
        st = temp.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1, 'RECEIPT_TEMP_TYPE')
        temp.unlink()
    with fresh_file(temp) as f:
        f.write((json.dumps(data, sort_keys=True, indent=2) + '\n').encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, root / 'receipt.json')


def finalize(args, root):
    phone_platform(root)
    receipt = root / 'receipt.json'
    st = receipt.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= MAX_JSON, 'RECEIPT_TYPE')
    data = json.loads(receipt.read_text())
    require(data['repository'] == REPO and data['run'] == args.run and data['attempt'] == 1
            and data['sha'] == args.sha and data['script_sha256'] == args.script_sha256
            and data['recipient_k1'] == args.recipient_k1 and data['recipient_k2'] == args.recipient_k2
            and data['tests'] == 'Q01-Q12_PASS_Q13_PENDING', 'RECEIPT_CONTEXT')
    context(args.run, args.sha, True)
    secrets = api_json('/environments/' + ENVIRONMENT + '/secrets?per_page=100')
    require(secrets['total_count'] == 0 and secrets['secrets'] == [], 'ENV_SECRET_REMAINS')
    for name in ('k1.agekey', 'k2.agekey', 'work', 'out', 'receipt.tmp'):
        p = root / name
        require(not p.exists() and not p.is_symlink(), 'LOCAL_CLEANUP_PENDING')
    data['tests'] = 'Q01-Q13_PASS_PAT_REVOCATION_PENDING'
    save_receipt(root, data)
    passed('Q13', 'logical cleanup; PAT revocation remains external')
    print('TRANSPORT_TESTS_PASS Q01-Q13; qualification pending external PAT revocation; no production admission', flush=True)


def main():
    os.umask(0o077)
    require(sys.version_info >= (3, 11), 'PYTHON_VERSION')
    def interrupted(*_):
        raise Reject('INTERRUPTED')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('build', 'receive', 'runner-cleanup', 'phone', 'finalize'))
    parser.add_argument('--run', type=int)
    parser.add_argument('--sha')
    parser.add_argument('--script-sha256')
    parser.add_argument('--recipient-k1')
    parser.add_argument('--recipient-k2')
    args = parser.parse_args()
    is_phone = args.mode in ('phone', 'finalize')
    root = private_root(is_phone)
    if is_phone:
        require(os.environ.get('GITHUB_ACTIONS') != 'true', 'PHONE_ONLY')
        require(args.run and HEX40.fullmatch(args.sha or '') and HEX64.fullmatch(args.script_sha256 or '')
                and sha(Path(__file__)) == args.script_sha256, 'PHONE_SOURCE_PIN')
        require('TRANSPORT_K1' not in os.environ, 'PHONE_SECRET_ENV')
        require(RECIPIENT.fullmatch(args.recipient_k1 or '')
                and RECIPIENT.fullmatch(args.recipient_k2 or '')
                and args.recipient_k1 != args.recipient_k2, 'APPROVED_RECIPIENTS')
    with locked(root):
        if args.mode == 'runner-cleanup':
            # Run even on a failed job; no production paths are accepted.
            runner_context()
            with scratch(root):
                remove_dir(root / 'out')
            require(not (root / 'work').exists() and not (root / 'out').exists(), 'RUNNER_RESIDUE')
            passed('RUNNER_CLEANUP')
        elif args.mode == 'finalize':
            # Do not erase evidence of leftover scratch.
            finalize(args, root)
        elif is_phone:
            with scratch(root) as work:
                receipt = phone(args, root, work)
            # Commit receipt only after cleanup and while the same lock is held.
            save_receipt(root, receipt)
            print('Q01-Q12 PASS; Q13 PENDING explicit key cleanup', flush=True)
        else:
            with scratch(root) as work:
                runner(args.mode, root, work)


if __name__ == '__main__':
    try:
        main()
    except Reject as exc:
        # Reject codes are fixed literals. Never expose remote bodies, URLs,
        # command arguments, identity contents or tracebacks.
        print('FAIL ' + str(exc), file=sys.stderr)
        sys.exit(1)
    except BaseException as exc:
        print('FAIL ' + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
