"""Durable, source-bound documentary sessions. Not operational A9."""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import stat
from ardrec.experiments import r414_reviewed_risk as risk

SCHEMA = 'ARDREC-R415-DOCUMENTARY-SESSION-v1'
MAX_GENERATIONS = 32
MAX_BYTES = 16 * 1024 * 1024
MAX_REVIEW_BYTES = 4 * 1024 * 1024


def need(ok, code):
    if not ok:
        raise ValueError(code)


def decode(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'PAYLOAD_SIZE')
    data = json.loads(raw)
    need(risk.canonical(data) == raw, 'NONCANONICAL_PAYLOAD')
    return data


def private_dir(path):
    p = Path(path)
    s = p.lstat()
    need(p.is_absolute() and p.resolve(strict=True) == p and stat.S_ISDIR(s.st_mode)
         and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700, 'PRIVATE_SESSION_DIR')
    return p


def private_file(p):
    s = p.lstat()
    need(p.resolve(strict=True) == p and stat.S_ISREG(s.st_mode) and s.st_nlink == 1
         and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600, 'PRIVATE_SESSION_FILE')


class _PreviewRollback(Exception):
    """Internal control flow: transaction must roll back before preview returns."""
    def __init__(self, result):
        self.result = result


class Session:
    def __init__(self, directory, material, material_pin, *, create=False, math=None, excluded=(), read_only=False):
        need(type(read_only) is bool and not (read_only and create)
             and (excluded is not None or read_only), 'READ_ONLY_SESSION')
        self.read_only = read_only
        self.directory = private_dir(directory)
        self.path = self.directory / 'session.sqlite3'
        risk.verify_seal(material, material_pin)
        self.material = decode(risk.canonical(material))
        self.material_pin = material_pin
        self.math = math
        self.excluded = frozenset(() if excluded is None else excluded) | {r['main_file_sha256'] for r in material['records']}
        for h in self.excluded:
            risk.pin(h)
        if create:
            fd = os.open(self.path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
            os.close(fd)
        private_file(self.path)
        for suffix in ('-journal','-wal','-shm'):
            p = Path(str(self.path)+suffix)
            if p.exists() or p.is_symlink():
                private_file(p)
        source = self.path.as_uri() + '?mode=ro' if read_only else self.path
        self.db = sqlite3.connect(source, uri=read_only, isolation_level=None, timeout=5)
        try:
            self.db.execute('PRAGMA trusted_schema=OFF')
            self.db.execute('PRAGMA foreign_keys=ON')
            if read_only:
                self.db.execute('PRAGMA query_only=ON')
            else:
                self.db.execute('PRAGMA synchronous=FULL')
            need(self.db.execute('PRAGMA journal_mode').fetchone()[0]=='delete', 'JOURNAL_MODE')
            if create:
                with self.transaction():
                    self.db.execute('CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), schema TEXT NOT NULL, material TEXT NOT NULL, exclusions BLOB NOT NULL)')
                    self.db.execute('CREATE TABLE supports (sha TEXT PRIMARY KEY, raw BLOB NOT NULL)')
                    self.db.execute('CREATE TABLE generations (seq INTEGER PRIMARY KEY, parent TEXT, seal TEXT UNIQUE NOT NULL, payload BLOB NOT NULL)')
                    self.db.execute('INSERT INTO meta VALUES(1,?,?,?)', (SCHEMA, material_pin, risk.canonical(sorted(self.excluded))))
                    report = self.calculate([])
                    self.insert(0, None, [], report)
            with self.transaction():
                if excluded is None:
                    stored = self.db.execute('SELECT exclusions FROM meta WHERE id=1').fetchone()
                    need(stored is not None, 'SESSION_CONTEXT_CHANGED')
                    values = decode(stored[0])
                    need(type(values) is list and all(type(h) is str for h in values), 'SESSION_EXCLUSIONS')
                    for h in values:
                        risk.pin(h)
                    need(values == sorted(set(values)) and self.excluded <= set(values), 'SESSION_EXCLUSIONS')
                    self.excluded = frozenset(values)
                self.replay()
        except BaseException:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.db.close()

    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN' if self.read_only else 'BEGIN IMMEDIATE')
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def support(self, h):
        risk.pin(h)
        need(h not in self.excluded, 'ADMINISTRATIVE_SUPPORT_EXCLUDED')
        row = self.db.execute('SELECT raw FROM supports WHERE sha=?', (h,)).fetchone()
        need(row is not None, 'SUPPORT_MISSING')
        raw = row[0]
        need(type(raw) is bytes and 0 < len(raw) <= 1024*1024 and hashlib.sha256(raw).hexdigest()==h, 'SUPPORT_TAMPER')
        return raw

    def calculate(self, reviews):
        return risk.evaluate(self.material, self.material_pin, reviews, self.support, math=self.math)

    def body(self, seq, parent, reviews, report):
        return {'schema':SCHEMA, 'generation':seq, 'previous_sha256':parent,
                'material_sha256':self.material_pin, 'reviews':reviews, 'report':report,
                'scope':'DOCUMENTARY_SESSION_ONLY','a9':'NOT_PUBLISHED','p8':'NO-GO'}

    def insert(self, seq, parent, reviews, report):
        body = self.body(seq,parent,reviews,report)
        raw = risk.canonical(body)
        need(len(raw)<=MAX_BYTES,'SNAPSHOT_LIMIT')
        seal = risk.digest(body)
        self.db.execute('INSERT INTO generations VALUES(?,?,?,?)',(seq,parent,seal,raw))
        return {**body,'sha256':seal}

    def replay(self, expected=None):
        if expected is not None:
            risk.pin(expected)
        meta = self.db.execute('SELECT id,schema,material,exclusions FROM meta').fetchall()
        need(meta==[(1,SCHEMA,self.material_pin,risk.canonical(sorted(self.excluded)))], 'SESSION_CONTEXT_CHANGED')
        need(self.db.execute('PRAGMA quick_check').fetchall()==[('ok',)], 'SQLITE_INTEGRITY')
        count, total = self.db.execute('SELECT count(*),coalesce(sum(length(raw)),0) FROM supports').fetchone()
        need(count<=32768 and total<=MAX_BYTES, 'SUPPORT_STORE_LIMIT')
        entries = self.db.execute('SELECT seq,parent,seal,length(payload) FROM generations ORDER BY seq').fetchall()
        need(1<=len(entries)<=MAX_GENERATIONS and all(0<n<=MAX_BYTES for _,_,_,n in entries), 'GENERATION_DOMAIN')
        old, previous = [], None
        used=set()
        for i,(seq,parent,seal,_) in enumerate(entries):
            need(seq==i and parent==previous,'CHAIN_BROKEN')
            risk.pin(seal)
            raw=self.db.execute('SELECT payload FROM generations WHERE seq=?',(seq,)).fetchone()[0]
            doc=decode(raw)
            need(risk.digest(doc)==seal,'GENERATION_TAMPER')
            reviews=doc['reviews']
            need(type(reviews) is list and len(risk.canonical(reviews))<=MAX_REVIEW_BYTES and
                 (reviews==[] if i==0 else len(reviews)>len(old) and reviews[:len(old)]==old),'REVIEW_HISTORY_REWRITTEN')
            result=self.calculate(reviews)
            need(doc==self.body(i,parent,reviews,result),'REPLAY_MISMATCH')
            used.update(h for r in reviews for h in r['support_sha256'])
            old,previous=reviews,seal
        actual={r[0] for r in self.db.execute('SELECT sha FROM supports')}
        need(actual==used,'UNREFERENCED_SUPPORT')
        if expected is not None:
            need(previous==expected,'STALE_OR_CHANGED_HEAD')
        return {**doc,'sha256':previous}

    def status(self, expected):
        with self.transaction():
            return self.replay(expected)

    def preview_append(self, expected, reviews, supports):
        """Compute the exact candidate using native replay, then roll back all writes."""
        try:
            self._append(expected, reviews, supports, expected_next=None, preview=True)
        except _PreviewRollback as stop:
            return stop.result
        raise AssertionError('PREVIEW_DID_NOT_ROLL_BACK')

    def reconcile_append(self, expected, expected_next):
        """Read back one planned transition against two independently retained pins.

        An unrelated or later head is rejected. Never retries or commits automatically.
        """
        risk.pin(expected)
        risk.pin(expected_next)
        need(expected != expected_next, 'IDENTICAL_TRANSITION_HEADS')
        with self.transaction():
            current = self.replay()
            if current['sha256'] == expected:
                return 'NOT_COMMITTED'
            need(current['sha256'] == expected_next and
                 current['previous_sha256'] == expected, 'UNEXPECTED_RECONCILIATION_HEAD')
            return 'COMMITTED'

    def append(self, expected, reviews, supports, *, expected_next=None):
        """Append reviewed assertions, optionally pinning the exact successor before commit."""
        return self._append(expected, reviews, supports, expected_next=expected_next, preview=False)

    def _append(self, expected, reviews, supports, *, expected_next, preview):
        need(not self.read_only, 'READ_ONLY_SESSION')
        risk.pin(expected)
        if expected_next is not None:
            risk.pin(expected_next)
            need(expected_next != expected, 'IDENTICAL_TRANSITION_HEADS')
        need(type(reviews) is list and 1<=len(reviews)<=2048 and len(risk.canonical(reviews))<=MAX_REVIEW_BYTES,'NEW_REVIEW_DOMAIN')
        need(type(supports) is dict,'SUPPORT_MAP')
        required={h for r in reviews for h in r['support_sha256']}
        need(set(supports).issubset(required),'UNREQUESTED_SUPPORT')
        with self.transaction():
            current=self.replay(expected)
            seq=current['generation']+1
            need(seq<MAX_GENERATIONS,'GENERATION_LIMIT')
            for h,raw in supports.items():
                risk.pin(h)
                need(h not in self.excluded and type(raw) is bytes and 0<len(raw)<=1024*1024 and hashlib.sha256(raw).hexdigest()==h,'SUPPORT_INVALID')
                previous=self.db.execute('SELECT raw FROM supports WHERE sha=?',(h,)).fetchone()
                if previous is None:
                    self.db.execute('INSERT INTO supports VALUES(?,?)',(h,raw))
                else:
                    need(previous[0]==raw,'SUPPORT_COLLISION')
            merged=current['reviews']+reviews
            need(len(risk.canonical(merged))<=MAX_REVIEW_BYTES,'REVIEW_SIZE_LIMIT')
            result=self.calculate(merged)
            doc=self.insert(seq,expected,merged,result)
            need(self.replay(doc['sha256'])==doc,'POSTWRITE_REPLAY')
            if expected_next is not None:
                need(doc['sha256'] == expected_next, 'SUCCESSOR_HEAD_MISMATCH')
            if preview:
                raise _PreviewRollback(doc)
            return doc
