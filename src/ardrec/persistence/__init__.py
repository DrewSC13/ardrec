"""Generaciones inmutables y diario transaccional para un escritor local Linux."""

from copy import deepcopy
from dataclasses import replace
import fcntl
import os
from pathlib import Path
import re
import stat
import threading
import uuid

from ardrec.messages import decode_message, encode_message
from ardrec.state import (
    ConfirmedState, GlobalState, Incorporation, InvocationPhase, PUBLISHABLE,
    Truth, Transition, ServicePhase, finish_invocation, mark_uncertain, record_report, reserve_attempt,
    transition_service,
)
from .codec import (
    MAX_OBJECT_BYTES, StorageError, canonical, digest, exact_fields, pack,
    parse, require, unpack,
)

from ._atomic_install import rename_noreplace
from .generation_custody import SimulatedCustody

FORMAT = "ardrec-store-1"
CUSTODIED_HEAD_FORMAT = "ardrec-store-1-custody-simulated-v1"
MAX_RECORDS = 100_000
INITIALIZATIONS = {"initialize", "initialize_analytical_v1", "initialize_analytical_counters_v1"}
PUBLICATIONS = {"publish", "publish_analytical_v1", "publish_analytical_counters_v1"}
COUNTER_OPERATIONS = {"initialize_analytical_counters_v1", "publish_analytical_counters_v1"}
SEMANTIC_OPERATIONS = {"initialize_analytical_semantics_v1", "publish_analytical_semantics_v1"}
PREPARED_INITIALIZATION = "initialize_prepared_v1"
INITIALIZATIONS |= {"initialize_analytical_semantics_v1", PREPARED_INITIALIZATION}
PUBLICATIONS |= {"publish_analytical_semantics_v1"}
COUNTER_OPERATIONS |= SEMANTIC_OPERATIONS
ANALYTICAL_OPERATIONS = {"initialize_analytical_v1", "publish_analytical_v1"} | COUNTER_OPERATIONS


def _semantic_context(sources, pin):
    require((sources is None) == (pin is None), "semantic_sources_pin_pair_required")
    if sources is None:
        return None
    require(type(sources) is dict and set(sources) == {
        "rules", "initial", "dependencies", "controls", "binding",
        "expected_binding_sha256", "catalog", "expected_catalog_sha256",
    }, "semantic_sources_invalid")
    _hash(pin)
    return deepcopy(sources), pin


def _load_semantic(archive, sha, state, context, source_pin, previous=None, previous_state=None):
    # Import lazily: the documentary producer itself imports persistence.
    from ardrec.coordination.native_analytical_contract import (
        build_candidate, verify_recovered, verify_successor,
    )
    require(context is not None, "semantic_sources_required")
    sources, pin = context
    _hash(source_pin)
    require(pin == source_pin, "semantic_source_pin_mismatch")
    require((previous is None) == (previous_state is None), "semantic_previous_pair_required")
    snapshot = _load_analytical(archive, sha, state, previous, counters=True)
    candidate = verify_recovered(snapshot, state, expected_snapshot_sha256=sha, **sources)
    require(candidate.source_sha256 == pin, "semantic_source_pin_mismatch")
    require(candidate.complete_catalog is True, "semantic_catalog_incomplete")
    if previous is not None:
        previous_candidate = build_candidate(previous_state, **sources)
        require(
            previous.snapshot_sha256 == previous_candidate.snapshot_sha256
            and previous.projections == previous_candidate.projections
            and previous.references == previous_candidate.references,
            "semantic_previous_recovery_mismatch",
        )
        verify_successor(previous_candidate, candidate)
    return snapshot


def _argument_fields(operation, names):
    if operation in ANALYTICAL_OPERATIONS:
        names = (*names, "snapshot_sha256")
    if operation in SEMANTIC_OPERATIONS:
        names = (*names, "semantic_source_sha256")
    return names


def _load_analytical(archive, sha, state, previous=None, *, counters=False):
    """Verificar archivo y, en el modo versionado, contadores contra recibos."""
    from ardrec.analytical import check_frozen_compatibility
    from ardrec.analytical_references import check_operational_alignment
    from .analytical_archive import AnalyticalArchive
    _hash(sha)
    require(type(archive) is AnalyticalArchive, "analytical_archive_required")
    snapshot = archive.load(sha)
    check_operational_alignment(snapshot.projections, state)
    if counters:
        from ardrec.analytical_counters import check_execution_counters
        check_execution_counters(snapshot, state)
    if previous is not None:
        before = {p.service_scenario_id: p for p in previous.projections}
        require(set(before) == {p.service_scenario_id for p in snapshot.projections},
                "analytical_service_set_changed")
        for projection in snapshot.projections:
            check_frozen_compatibility(before[projection.service_scenario_id], projection)
    return snapshot


def _generation_value(operation, previous, state, args):
    value = {"format": FORMAT, "previous": previous, "state": pack(state)}
    if operation in ANALYTICAL_OPERATIONS:
        value["analytical_snapshot_sha256"] = args["snapshot_sha256"]
    if operation in SEMANTIC_OPERATIONS:
        value["analytical_validation"] = "native_semantics_v1"
        value["semantic_source_sha256"] = args["semantic_source_sha256"]
    elif operation in COUNTER_OPERATIONS:
        value["analytical_validation"] = "execution_counters_v1"
    return value


def _hash(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "hash_invalid")


def _id(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) is not None,
            "identifier_invalid")


def _index(value):
    require(type(value) is int and 0 <= value < 2**63, "index_invalid")


def _initial(state):
    require(type(state) is GlobalState and state.confirmed.generation == 0
            and state.services == state.confirmed.services and not state.attempts
            and not state.simulation and state.invocation is InvocationPhase.EN_CURSO,
            "initial_state_invalid")
    return replace(state, authority=Truth.VERDADERO)


def _prepared_initial(state, expected_state_sha256):
    """A distinct genesis; neither an effective grant nor an A9 publication."""
    _hash(expected_state_sha256)
    require(type(state) is GlobalState and state.authority is Truth.FALSO
            and state.confirmed.generation == 0 and not state.confirmed.incorporated_events
            and state.services == state.confirmed.services and not state.attempts
            and not state.simulation and state.invocation is InvocationPhase.EN_CURSO
            and all(s.phase is ServicePhase.PREPARADO and not s.local_trace for s in state.services),
            "prepared_initial_state_invalid")
    require(digest(canonical(pack(state))) == expected_state_sha256, "prepared_state_pin_mismatch")
    return state


def _publish(state, expected_generation, reference, event):
    _index(expected_generation)
    _id(reference)
    _id(event)
    require(state.invocation is InvocationPhase.EN_CURSO and not state.simulation, "publication_forbidden")
    require(state.confirmed.generation == expected_generation, "stale_generation")
    require(reference != state.confirmed.generation_reference, "generation_reference_reused")
    require(all(s.phase in PUBLISHABLE for s in state.services), "candidate_not_publishable")
    pending = tuple(a for a in state.attempts if a.pending)
    require(all(a.technical_resolved for a in pending), "attempt_unresolved")
    require(state.services != state.confirmed.services or pending, "empty_publication")
    for attempt in pending:
        service = next(s for s in state.services if s.service_scenario_id == attempt.identity["service_scenario_id"])
        steps = {step.transition for step in service.local_trace}
        expected = (Transition.PREPARAR if attempt.identity["scope"] == "discovery" else
                    Transition.APLICAR_NO_INICIO if attempt.snapshot["phase"] == "not_started" else
                    Transition.APLICAR_RESULTADO)
        require(expected in steps or Transition.DETENER in steps, "effects_not_staged")
    events = [step.context.event_reference for s in state.services for step in s.local_trace]
    require(event not in events, "event_reused")
    events.append(event)
    require(len(events) == len(set(events))
            and not set(events).intersection(state.confirmed.incorporated_events), "event_reused")
    # El recibo y la generación se publican juntos; no existe una marca posterior indispensable.
    generation = expected_generation + 1
    services = tuple(replace(s, local_trace=()) for s in state.services)
    confirmed = replace(state.confirmed, generation=generation, generation_reference=reference,
                        services=services, incorporated_events=(*state.confirmed.incorporated_events, *events))
    attempts = tuple(replace(a, incorporation=Incorporation(event, generation)) if a.pending else a
                     for a in state.attempts)
    return replace(state, confirmed=confirmed, services=services, attempts=attempts)


def _reduce(state, operation, args):
    require(type(operation) is str and type(args) is dict, "operation_invalid")
    if operation == PREPARED_INITIALIZATION:
        exact_fields(args, ("state", "state_sha256"))
        require(state is None, "duplicate_initialization")
        return _prepared_initial(args["state"], args["state_sha256"])
    if operation in INITIALIZATIONS:
        exact_fields(args, _argument_fields(operation, ("state",)))
        if operation in SEMANTIC_OPERATIONS:
            _hash(args["semantic_source_sha256"])
        if operation in ANALYTICAL_OPERATIONS:
            _hash(args["snapshot_sha256"])
        require(state is None, "duplicate_initialization")
        return _initial(args["state"])
    require(state is not None, "initialization_missing")
    # The historical genesis produces VERDADERO. A prepared genesis remains
    # non-authorizing until a separately reviewed, versioned grant operation exists.
    require(state.authority is Truth.VERDADERO, "prepared_store_read_only")
    if operation in {"reconcile_query_v1", "reconcile_reply_v1"}:
        from ardrec.reconciliation import reduce_record
        return reduce_record(state, operation, args)
    if operation == "reserve":
        exact_fields(args, ("request", "decision_reference"))
        _id(args["decision_reference"])
        return reserve_attempt(state, decode_message(args["request"]))
    if operation == "report":
        exact_fields(args, ("attempt_id", "message", "query"))
        return record_report(state, args["attempt_id"], decode_message(args["message"]),
                             query=None if args["query"] is None else decode_message(args["query"]))
    if operation == "uncertain":
        exact_fields(args, ("attempt_id", "reason_reference"))
        return mark_uncertain(state, **args)
    if operation == "transition":
        exact_fields(args, ("service_id", "transition", "context"))
        return transition_service(state, **args)
    if operation in PUBLICATIONS:
        names = ("expected_generation", "reference", "event")
        exact_fields(args, _argument_fields(operation, names))
        if operation in SEMANTIC_OPERATIONS:
            _hash(args["semantic_source_sha256"])
        if operation in ANALYTICAL_OPERATIONS:
            _hash(args["snapshot_sha256"])
        return _publish(state, **{name: args[name] for name in names})
    if operation == "finish":
        exact_fields(args, ("outcome", "reason_reference"))
        return finish_invocation(state, **args)
    raise StorageError("operation_unknown")


class DurableStore:
    """Sesión exclusiva; nunca despacha herramientas ni confirma soportes externos."""

    def __init__(self):
        raise TypeError("Usar DurableStore.create u open")

    @classmethod
    def _session(cls, path, record_id, configuration_sha256, creating, fault, analytical_archive, custody, semantic_context=None):
        _id(record_id)
        _hash(configuration_sha256)
        self = object.__new__(cls)
        self._fds = []
        self._pid = os.getpid()
        self._thread = threading.get_ident()
        self._closed = False
        self._poisoned = True
        self._fault = fault or (lambda point: None)
        self._record = record_id
        self._configuration = configuration_sha256
        self._path = Path(os.path.abspath(path))
        self._head_raw = None
        self._head = None
        self._state = None
        self._queries = {}
        self._analytical_archive = analytical_archive
        self._analytical_snapshot_sha256 = None
        self._counter_validation = False
        self._semantic_context = semantic_context
        self._semantic_state = None
        self._semantic_source_sha256 = None
        self._custody = custody
        try:
            # Abrir cada componente sin seguir enlaces, conservando descriptores propios.
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                parts = self._path.parts[1:]
                require(bool(parts), "root_forbidden")
                for part in parts[:-1]:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    dir_fd=parent)
                    os.close(parent)
                    parent = child
                if creating:
                    os.mkdir(parts[-1], mode=0o700, dir_fd=parent)
                    os.fsync(parent)
                self._root = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     dir_fd=parent)
                self._fds.append(self._root)
            finally:
                os.close(parent)
            root_stat = os.fstat(self._root)
            require(root_stat.st_uid == os.geteuid() and root_stat.st_mode & 0o077 == 0, "directory_not_private")
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            if creating:
                flags |= os.O_CREAT | os.O_EXCL
            self._lock = os.open("LOCK", flags, 0o600, dir_fd=self._root)
            self._fds.append(self._lock)
            self._regular(self._lock)
            try:
                fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise StorageError("writer_busy") from error
            if creating:
                os.fsync(self._lock)
            self._directories = {}
            for name in ("generations", "journal"):
                if creating:
                    os.mkdir(name, mode=0o700, dir_fd=self._root)
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=self._root)
                self._fds.append(fd)
                self._directories[name] = fd
                info = os.fstat(fd)
                require(info.st_dev == root_stat.st_dev and info.st_uid == os.geteuid()
                        and info.st_mode & 0o077 == 0, "directory_invalid")
                os.fsync(fd)
            os.fsync(self._root)
            self._bind_custody(creating)
            self._poisoned = False
            return self
        except BaseException:
            self.close()
            raise

    @classmethod
    def create(cls, path, initial, *, fault=None, analytical_archive=None, snapshot_sha256=None,
               validate_counters=False, custody=None, semantic_sources=None,
               expected_semantic_source_sha256=None):
        initial = _initial(initial)
        require(type(validate_counters) is bool, "counter_mode_invalid")
        semantic = _semantic_context(semantic_sources, expected_semantic_source_sha256)
        require(semantic is None or not validate_counters, "semantic_mode_ambiguous")
        require(not (validate_counters or semantic is not None) or snapshot_sha256 is not None,
                "analytical_anchor_required")
        if semantic is not None:
            _load_semantic(analytical_archive, snapshot_sha256, initial, semantic, semantic[1])
        elif snapshot_sha256 is not None:
            _load_analytical(analytical_archive, snapshot_sha256, initial, counters=validate_counters)
        self = cls._session(path, initial.confirmed.record_id,
                            initial.confirmed.configuration_sha256, True, fault, analytical_archive, custody, semantic)
        try:
            operation, args = "initialize", {"state": initial}
            if snapshot_sha256 is not None:
                operation = "initialize_analytical_counters_v1" if validate_counters else "initialize_analytical_v1"
                args["snapshot_sha256"] = snapshot_sha256
                if semantic is not None:
                    operation = "initialize_analytical_semantics_v1"
                    args["semantic_source_sha256"] = semantic[1]
            self._commit(operation, args)
            return self
        except BaseException:
            self.close()
            raise

    @classmethod
    def create_prepared(cls, path, initial, *, expected_state_sha256, fault=None):
        """Create a native durable generation zero without promoting authority.

        No grant, reservation, analytical publication, or network operation.
        The initial state must be independently pinned by the caller.
        """
        initial = _prepared_initial(initial, expected_state_sha256)
        self = cls._session(path, initial.confirmed.record_id,
                            initial.confirmed.configuration_sha256, True, fault, None, None)
        try:
            self._commit(PREPARED_INITIALIZATION, {"state": initial, "state_sha256": expected_state_sha256})
            return self
        except BaseException:
            self.close()
            raise

    @classmethod
    def open(cls, path, *, record_id, configuration_sha256, expected_head=None, fault=None, analytical_archive=None,
             custody=None, semantic_sources=None, expected_semantic_source_sha256=None):
        semantic = _semantic_context(semantic_sources, expected_semantic_source_sha256)
        self = cls._session(path, record_id, configuration_sha256, False, fault, analytical_archive, custody, semantic)
        try:
            self._recover(expected_head)
            return self
        except BaseException:
            self.close()
            raise

    def _bind_custody(self, creating):
        """Explicit simulated mode; a marked store cannot silently open as legacy."""
        try:
            marker = self._read(self._root, "CUSTODY")
        except FileNotFoundError:
            marker = None
        if self._custody is None:
            require(marker is None, "custody_required")
            return
        require(type(self._custody) is SimulatedCustody, "simulated_custody_required")
        paths = (self._path.resolve(), self._custody.directory.path.resolve(),
                 self._custody.anchor.directory.path.resolve())
        require(all(a != b and a not in b.parents and b not in a.parents
                    for i, a in enumerate(paths) for b in paths[i+1:]), "custody_paths_not_separate")
        binding = canonical({"mode": "simulated-v1", "ledger": str(paths[1]), "anchor": str(paths[2])})
        if creating:
            require(marker is None and self._custody.inspect(None) == "SIMULATED_MATCH", "custody_genesis_invalid")
            temp = self._temp(self._root, binding, "custody_marker")
            rename_noreplace(self._root, temp, "CUSTODY")
            os.fsync(self._root)
        else:
            require(marker == binding, "custody_binding_mismatch")
        self._custody_marker = binding

    @property
    def _head_format(self):
        return FORMAT if self._custody is None else CUSTODIED_HEAD_FORMAT

    def _custody_event(self, head, raw, state, operation, previous, analytical):
        return {"record_id": self._record, "execution_id": state.execution_id,
                "configuration_sha256": self._configuration, "sequence": head["sequence"],
                "operation": operation, "previous_head_sha256": previous,
                "new_head_sha256": digest(raw), "journal_sha256": head["journal_digest"],
                "generation_sha256": head["generation_digest"],
                "analytical_snapshot_sha256": analytical}

    @staticmethod
    def _regular(fd):
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid(), "file_invalid")
        return info

    def _read(self, folder, name):
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
        try:
            info = self._regular(fd)
            require(info.st_size <= MAX_OBJECT_BYTES, "object_too_large")
            data = bytearray()
            while True:
                chunk = os.read(fd, min(65536, MAX_OBJECT_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= MAX_OBJECT_BYTES, "object_too_large")
            require(len(data) == info.st_size, "file_changed")
            return bytes(data)
        finally:
            os.close(fd)

    def _object(self, folder, sha):
        _hash(sha)
        raw = self._read(self._directories[folder], sha + ".json")
        require(digest(raw) == sha, "object_hash_mismatch")
        return parse(raw)

    def _check(self):
        require(not self._closed and not self._poisoned, "session_unavailable")
        require(os.getpid() == self._pid and threading.get_ident() == self._thread, "session_owner_mismatch")
        try:
            pairs = [(self._lock, self._root, "LOCK")]
            pairs.extend((fd, self._root, name) for name, fd in self._directories.items())
            for fd, parent, name in pairs:
                actual = os.stat(name, dir_fd=parent, follow_symlinks=False)
                opened = os.fstat(fd)
                require((actual.st_dev, actual.st_ino) == (opened.st_dev, opened.st_ino), "path_replaced")
            actual = os.stat(self._path, follow_symlinks=False)
            opened = os.fstat(self._root)
            require((actual.st_dev, actual.st_ino) == (opened.st_dev, opened.st_ino), "path_replaced")
            if self._head_raw is not None:
                require(self._read(self._root, "HEAD") == self._head_raw, "head_changed")
            if self._custody is not None:
                require(self._read(self._root, "CUSTODY") == self._custody_marker, "custody_binding_changed")
                if self._head_raw is not None:
                    require(self._custody.inspect(digest(self._head_raw)) == "SIMULATED_MATCH",
                            "custody_not_finalized")
            if self._analytical_snapshot_sha256 is not None:
                self._validated_analytical()
        except BaseException:
            self._poisoned = True
            raise

    def _validated_analytical(self):
        if self._semantic_state is not None:
            # Reconstruct the state at publication, not pending changes in HEAD.
            from ardrec.analytical_references import check_operational_alignment
            from ardrec.analytical_counters import check_execution_counters
            snapshot = _load_semantic(self._analytical_archive, self._analytical_snapshot_sha256,
                self._semantic_state, self._semantic_context, self._semantic_source_sha256)
            check_operational_alignment(snapshot.projections, self._state)
            check_execution_counters(snapshot, self._state)
            return snapshot
        return _load_analytical(self._analytical_archive, self._analytical_snapshot_sha256,
                                self._state, counters=self._counter_validation)

    def _temp(self, folder, raw, label):
        name = ".pending-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=folder)
        try:
            self._fault(label + ":created")
            # Tratar escrituras cortas y rechazar un escritor sin progreso.
            middle = max(1, len(raw) // 2)
            for index, part in enumerate((raw[:middle], raw[middle:])):
                view = memoryview(part)
                while view:
                    written = os.write(fd, view)
                    require(written > 0, "write_stalled")
                    view = view[written:]
                self._fault(label + (":partial" if index == 0 else ":written"))
            os.fchmod(fd, 0o400)
            os.fsync(fd)
            self._fault(label + ":synced")
            return name
        finally:
            os.close(fd)

    def _install(self, folder_name, value):
        folder = self._directories[folder_name]
        raw = canonical(value)
        sha = digest(raw)
        name = sha + ".json"
        temp = self._temp(folder, raw, folder_name)
        try:
            rename_noreplace(folder, temp, name)
        except FileExistsError:
            require(self._read(folder, name) == raw, "object_collision")
            os.unlink(temp, dir_fd=folder)
        self._fault(folder_name + ":installed")
        os.fsync(folder)
        self._fault(folder_name + ":durable")
        return sha

    def _commit(self, operation, args):
        self._check()
        # Validar completamente antes de abrir la frontera de escritura.
        from ardrec.reconciliation import QUERY, REPLY, advance_index
        queries = advance_index(self._queries, self._state, operation, args)
        from ardrec.temporal import audit_current
        if operation == REPLY and queries is self._queries:
            audit_current(self._state, queries)
            return self.state
        require(not (self._analytical_snapshot_sha256 is not None and operation == "publish"),
                "analytical_anchor_required")
        require(not (self._counter_validation and operation in PUBLICATIONS
                     and operation not in COUNTER_OPERATIONS), "counter_validation_required")
        require(not (self._semantic_state is not None and operation in PUBLICATIONS
                     and operation not in SEMANTIC_OPERATIONS), "semantic_validation_required")
        require(operation != "publish_analytical_semantics_v1" or self._semantic_state is not None,
                "semantic_initialization_required")
        new_state = _reduce(self._state, operation, args)
        if operation in ANALYTICAL_OPERATIONS:
            previous = (None if self._analytical_snapshot_sha256 is None else self._validated_analytical())
            if operation in SEMANTIC_OPERATIONS:
                _load_semantic(
                    self._analytical_archive, args["snapshot_sha256"], new_state,
                    self._semantic_context, args["semantic_source_sha256"], previous,
                    self._semantic_state,
                )
            else:
                _load_analytical(self._analytical_archive, args["snapshot_sha256"], new_state, previous,
                                 counters=operation in COUNTER_OPERATIONS)
        # Revalidar antes de escribir; mantener la reducción histórica congelada.
        if operation not in {"uncertain", "finish"}:
            audit_current(new_state, queries)
        if self._state == new_state and operation not in {QUERY, REPLY}:
            return self.state
        packed_args = pack(args)
        state_hash = digest(canonical(pack(new_state)))
        seq = 0 if self._head is None else self._head["sequence"] + 1
        require(seq < MAX_RECORDS, "journal_capacity")
        old_gen = None if self._head is None else self._head["generation_digest"]
        generation_value = None
        if operation in INITIALIZATIONS | PUBLICATIONS:
            generation_value = _generation_value(operation, old_gen, new_state, args)
            canonical(generation_value)
        # Las referencias de generaciones son únicas en toda la observación.
        if operation in PUBLICATIONS:
            require(args["reference"] not in self._generation_refs, "generation_reference_reused")
        canonical(packed_args)
        try:
            gen = self._install("generations", generation_value) if generation_value is not None else old_gen
            event = {"format": FORMAT, "sequence": seq,
                     "previous": None if self._head is None else self._head["journal_digest"],
                     "operation": operation, "args": packed_args, "state_sha256": state_hash,
                     "generation_digest": gen}
            journal = self._install("journal", event)
            head = {"format": self._head_format, "record_id": self._record, "configuration_sha256": self._configuration,
                    "sequence": seq, "journal_digest": journal, "generation_digest": gen,
                    "generation": new_state.confirmed.generation}
            raw = canonical({"head": head, "sha256": digest(canonical(head))})
            temp = self._temp(self._root, raw, "head")
            if self._custody is not None:
                previous = None if self._head_raw is None else digest(self._head_raw)
                binding = self._custody_event(head, raw, new_state, operation, previous,
                    args["snapshot_sha256"] if operation in ANALYTICAL_OPERATIONS else self._analytical_snapshot_sha256)
                self._custody.prepare(binding, previous)
                self._fault("custody:intent_durable")
                self._custody.extend_pending(previous, expected_event=binding)
                self._fault("custody:extended")
            self._fault("head:before_replace")
            os.replace(temp, "HEAD", src_dir_fd=self._root, dst_dir_fd=self._root)
            self._fault("head:replaced")
            os.fsync(self._root)
            self._fault("head:durable")
            if self._custody is not None:
                require(self._read(self._root, "HEAD") == raw, "head_changed")
                self._custody.finalize(digest(raw), expected_event=binding)
                self._fault("custody:finalized")
            # Solo después de sincronizar el directorio se devuelve confirmación.
            self._head, self._head_raw, self._state = head, raw, new_state
            self._queries = queries
            if operation in ANALYTICAL_OPERATIONS:
                self._analytical_snapshot_sha256 = args["snapshot_sha256"]
                self._counter_validation = operation in COUNTER_OPERATIONS
                if operation in SEMANTIC_OPERATIONS:
                    self._semantic_state = new_state
                    self._semantic_source_sha256 = args["semantic_source_sha256"]
            if operation in INITIALIZATIONS:
                self._generation_refs = {new_state.confirmed.generation_reference}
            elif operation in PUBLICATIONS:
                self._generation_refs.add(new_state.confirmed.generation_reference)
            self._fault("commit:acknowledge")
            return self.state
        except BaseException:
            self._poisoned = True
            raise

    def _recover(self, expected_head):
        try:
            observed = self._read(self._root, "HEAD")
        except FileNotFoundError:
            if self._custody is None:
                raise
            observed = None
        raw = observed
        custody_status, custody_events = None, []
        observed_digest = None if observed is None else digest(observed)
        if self._custody is not None:
            custody_status, custody_events = self._custody.native_snapshot(observed_digest)
            if custody_status != "SIMULATED_MATCH":
                # Only the explicitly recorded intent may identify a candidate.
                pending = custody_events[-1]
                j = self._object("journal", pending["journal_sha256"])
                g = self._object("generations", pending["generation_sha256"])
                candidate_state = unpack(g["state"])
                candidate = {"format": self._head_format, "record_id": self._record,
                             "configuration_sha256": self._configuration, "sequence": pending["sequence"],
                             "journal_digest": pending["journal_sha256"], "generation_digest": pending["generation_sha256"],
                             "generation": candidate_state.confirmed.generation}
                require(j["generation_digest"] == candidate["generation_digest"], "custody_generation_mismatch")
                raw = canonical({"head": candidate, "sha256": digest(canonical(candidate))})
                require(digest(raw) == pending["new_head_sha256"], "custody_candidate_mismatch")
        require(raw is not None, "custody_head_missing")
        envelope = parse(raw)
        exact_fields(envelope, ("head", "sha256"))
        head = envelope["head"]
        exact_fields(head, ("format", "record_id", "configuration_sha256", "sequence",
                            "journal_digest", "generation_digest", "generation"))
        require(envelope["sha256"] == digest(canonical(head)), "head_hash_mismatch")
        require(head["format"] == self._head_format, "storage_version_incompatible")
        require(head["record_id"] == self._record and head["configuration_sha256"] == self._configuration,
                "store_identity_mismatch")
        if expected_head is not None:
            _hash(expected_head)
            require(digest(raw) == expected_head, "head_anchor_mismatch")
        _index(head["sequence"])
        _index(head["generation"])
        require(head["sequence"] < MAX_RECORDS, "journal_capacity")
        _hash(head["generation_digest"])
        chain = []
        journal_shas = []
        sha = head["journal_digest"]
        for seq in range(head["sequence"], -1, -1):
            event = self._object("journal", sha)
            exact_fields(event, ("format", "sequence", "previous", "operation", "args",
                                 "state_sha256", "generation_digest"))
            _index(event["sequence"])
            require(event["format"] == FORMAT and event["sequence"] == seq, "journal_sequence_invalid")
            chain.append(event)
            journal_shas.append(sha)
            sha = event["previous"]
        require(sha is None, "journal_root_invalid")
        state, gen = None, None
        self._generation_refs = set()
        from ardrec.reconciliation import advance_index
        queries = {}
        analytical = None
        counter_validation = False
        semantic_state, semantic_pin = None, None
        replayed_custody = []
        previous_head = None
        for event, journal_sha in zip(reversed(chain), reversed(journal_shas), strict=True):
            args = unpack(event["args"])
            queries = advance_index(queries, state, event["operation"], args)
            require(not (analytical is not None and event["operation"] == "publish"),
                    "analytical_anchor_required")
            require(not (counter_validation and event["operation"] in PUBLICATIONS
                         and event["operation"] not in COUNTER_OPERATIONS), "counter_validation_required")
            operation = event["operation"]
            require(not (semantic_state is not None and operation in PUBLICATIONS
                         and operation not in SEMANTIC_OPERATIONS), "semantic_validation_required")
            require(operation != "publish_analytical_semantics_v1" or semantic_state is not None,
                    "semantic_initialization_required")
            state = _reduce(state, operation, args)
            if operation in ANALYTICAL_OPERATIONS:
                counter_validation = operation in COUNTER_OPERATIONS
                if operation in SEMANTIC_OPERATIONS:
                    pin = args["semantic_source_sha256"]
                    require(semantic_pin is None or pin == semantic_pin, "semantic_source_pin_mismatch")
                    analytical = _load_semantic(
                        self._analytical_archive, args["snapshot_sha256"], state,
                        self._semantic_context, pin, analytical, semantic_state,
                    )
                    semantic_state, semantic_pin = state, pin
                else:
                    analytical = _load_analytical(self._analytical_archive, args["snapshot_sha256"], state, analytical,
                                                  counters=counter_validation)
            require(digest(canonical(pack(state))) == event["state_sha256"], "replay_mismatch")
            if event["operation"] in INITIALIZATIONS | PUBLICATIONS:
                value = self._object("generations", event["generation_digest"])
                require(canonical(value) == canonical(_generation_value(event["operation"], gen, state, args)),
                        "generation_mismatch")
                ref = state.confirmed.generation_reference
                require(ref not in self._generation_refs, "generation_reference_reused")
                self._generation_refs.add(ref)
                gen = event["generation_digest"]
            require(event["generation_digest"] == gen, "generation_mismatch")
            if self._custody is not None:
                h = {"format": self._head_format, "record_id": self._record, "configuration_sha256": self._configuration,
                     "sequence": event["sequence"], "journal_digest": journal_sha, "generation_digest": gen,
                     "generation": state.confirmed.generation}
                hraw = canonical({"head": h, "sha256": digest(canonical(h))})
                replayed_custody.append(self._custody_event(h, hraw, state, event["operation"], previous_head,
                    None if analytical is None else analytical.snapshot_sha256))
                previous_head = digest(hraw)
        require(state.confirmed.record_id == self._record
                and state.confirmed.configuration_sha256 == self._configuration
                and state.confirmed.generation == head["generation"]
                and gen == head["generation_digest"], "authority_mismatch")
        require((semantic_state is None) == (self._semantic_context is None), "semantic_mode_mismatch")
        if semantic_state is not None:
            from ardrec.analytical_references import check_operational_alignment
            from ardrec.analytical_counters import check_execution_counters
            check_operational_alignment(analytical.projections, state)
            check_execution_counters(analytical, state)
        if self._custody is not None:
            require(replayed_custody == custody_events and previous_head == digest(raw), "custody_replay_mismatch")
            if custody_status != "SIMULATED_MATCH":
                pending = custody_events[-1]
                # No native publication or extension until replay and pin validation succeed.
                try:
                    current = self._read(self._root, "HEAD")
                except FileNotFoundError:
                    current = None
                require(current == observed, "head_changed")
                self._custody.extend_pending(observed_digest, expected_event=pending)
                if observed != raw:
                    temp = self._temp(self._root, raw, "head_recovery")
                    os.replace(temp, "HEAD", src_dir_fd=self._root, dst_dir_fd=self._root)
        # Estabilizar una sustitución visible cuyo acuse pudo perderse antes del cierre.
        fd = os.open("HEAD", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._root)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self._root)
        require(self._read(self._root, "HEAD") == raw, "head_changed")
        if self._custody is not None and custody_status != "SIMULATED_MATCH":
            self._custody.finalize(digest(raw), expected_event=custody_events[-1])
        self._head, self._head_raw, self._state = head, raw, state
        self._queries = queries
        self._analytical_snapshot_sha256 = None if analytical is None else analytical.snapshot_sha256
        self._counter_validation = counter_validation
        self._semantic_state, self._semantic_source_sha256 = semantic_state, semantic_pin
        self._check()

    @property
    def custody_status(self):
        self._check()
        return "SIMULATED_MATCH" if self._custody is not None else "NOT_CONFIGURED"

    @property
    def state(self):
        self._check()
        return self._state

    @property
    def head_sha256(self):
        self._check()
        return digest(self._head_raw)

    @property
    def analytical_snapshot_sha256(self):
        self._check()
        return self._analytical_snapshot_sha256

    @property
    def analytical_snapshot(self):
        """Instantánea anclada; el modo persistido determina la validación de contadores."""
        self._check()
        if self._analytical_snapshot_sha256 is None:
            return None
        try:
            return self._validated_analytical()
        except BaseException:
            self._poisoned = True
            raise

    def analytical_history(self):
        """Replay the immutable generation chain at this locked HEAD.

        Values are projections, not accredited technical risk. Pending journal
        changes are deliberately excluded. No reservation or publication occurs.
        """
        from ardrec.analytical import encode_projection
        from ardrec.analytical_references import decode
        from ardrec.contracts import ND
        from ardrec.coordination.native_analytical_semantics import native_history_window
        self._check()
        require(self._semantic_state is not None, "semantic_history_mode_required")
        head_pin = digest(self._head_raw)
        generation = self._state.confirmed.generation
        require(generation < MAX_RECORDS, "semantic_history_capacity")
        # The current generation digest is anchored in HEAD. Every previous
        # digest is in an immutable, content-addressed generation object.
        chain = []
        pin = self._head["generation_digest"]
        seen = set()
        for index in range(generation, -1, -1):
            require(pin not in seen, "semantic_history_duplicate")
            seen.add(pin)
            obj = self._object("generations", pin)
            exact_fields(obj, ("format", "previous", "state", "analytical_snapshot_sha256",
                               "analytical_validation", "semantic_source_sha256"))
            require(obj["format"] == FORMAT and
                    obj["analytical_validation"] == "native_semantics_v1" and
                    obj["semantic_source_sha256"] == self._semantic_source_sha256,
                    "semantic_history_source")
            state = unpack(obj["state"])
            require(type(state) is GlobalState and state.confirmed.generation == index and
                    state.confirmed.record_id == self._record and
                    state.confirmed.configuration_sha256 == self._configuration and
                    state.execution_id == self._state.execution_id,
                    "semantic_history_context")
            chain.append(pin)
            pin = obj["previous"]
        require(pin is None, "semantic_history_root")
        previous, previous_state = None, None
        rows = []
        refs = set()
        output_bytes = 0
        for pin in reversed(chain):
            obj = self._object("generations", pin)
            state = unpack(obj["state"])
            ref = state.confirmed.generation_reference
            require(ref not in refs, "semantic_history_reference_reused")
            refs.add(ref)
            snapshot = _load_semantic(self._analytical_archive,
                obj["analytical_snapshot_sha256"], state, self._semantic_context,
                self._semantic_source_sha256, previous, previous_state)
            projections = []
            for projection in snapshot.projections:
                raw = encode_projection(projection)
                # Genesis is a mathematical baseline. In this profile all
                # later risks are ND; none is a confirmed convergence sample.
                genesis = state.confirmed.generation == 0
                require(genesis or type(projection.analysis.recalibrated_risk) is ND,
                        "semantic_history_numeric_promotion")
                projections.append({"projection_sha256": digest(raw),
                    "projection": decode(raw),
                    "risk_scope": "INITIAL_BASELINE" if genesis else "ND",
                    "technical_risk_accredited": False,
                    "eligible_convergence_sample": False})
            row = {"generation": state.confirmed.generation,
                "generation_reference": ref, "generation_sha256": pin,
                "previous_generation_sha256": obj["previous"],
                "snapshot_sha256": snapshot.snapshot_sha256,
                "projections": projections}
            output_bytes += len(canonical(row))
            require(output_bytes <= MAX_OBJECT_BYTES, "semantic_history_output_capacity")
            rows.append(row)
            previous, previous_state = snapshot, state
        require(previous.snapshot_sha256 == self._analytical_snapshot_sha256 and
                previous_state == self._semantic_state, "semantic_history_head")
        self._check()
        require(digest(self._head_raw) == head_pin, "semantic_history_changed")
        result = {"schema": "ardrec-al06-native-history-1",
            "record_id": self._record, "execution_id": self._state.execution_id,
            "configuration_sha256": self._configuration, "head_sha256": head_pin,
            "source_sha256": self._semantic_source_sha256,
            "snapshot_sha256": previous.snapshot_sha256, "generation": generation,
            "generations": rows, "technical_truth_accredited": False,
            "convergence": native_history_window(previous),
            "operational_dispatch": False, "p8": "NO-GO"}
        result["sha256"] = digest(canonical(result))
        return result

    @property
    def temporal_status(self):
        from ardrec.messages import MessageError
        from ardrec.temporal import audit_current
        self._check()
        try:
            audit_current(self._state, self._queries)
        except MessageError:
            return "TEMPORAL_REVIEW_REQUIRED"
        return "PASS"

    @property
    def recovery_action(self):
        state = self.state
        if self.temporal_status != "PASS":
            return "TEMPORAL_REVIEW_REQUIRED"
        if state.invocation is not InvocationPhase.EN_CURSO:
            return "INVOCATION_ENDED"
        if state.authority is not Truth.VERDADERO:
            return "AWAITING_AUTHORITY"
        if any(entry["reply"] is None for entry in self._queries.values()):
            return "RECONCILE_QUERY_INCOMPLETE"
        pending = [a for a in state.attempts if a.pending]
        if pending:
            return "INCORPORATE_RESULT" if pending[0].technical_resolved else "RECONCILE_ATTEMPT"
        return "PUBLISH_CANDIDATE" if state.services != state.confirmed.services else "NONE"

    @property
    def reconciliation_history(self):
        self._check()
        return tuple(deepcopy(entry) for entry in self._queries.values())

    def reconciliation_receipt(self, expected_query_sha256):
        """Read exact historical reply and predecessor HEADs from the native journal.

        Only the anchored, already replayed chain is examined. No new reply,
        attempt, generation or external freshness claim is made.
        """
        _hash(expected_query_sha256)
        self._check()
        require(self.temporal_status == "PASS", "reconciliation_receipt_temporal")
        tip = self.head_sha256
        entries = [entry for entry in self._queries.values()
                   if digest(entry["query"]) == expected_query_sha256]
        require(len(entries) == 1, "reconciliation_receipt_query")
        entry = entries[0]
        reply = entry["reply"]
        require(reply is not None and reply["failure"] is None and
                reply["response"] is not None, "reconciliation_receipt_unresolved")
        def head_for(event, sha):
            generation = unpack(self._object("generations", event["generation_digest"])["state"])
            h = {"format": self._head_format, "record_id": self._record,
                 "configuration_sha256": self._configuration, "sequence": event["sequence"],
                 "journal_digest": sha, "generation_digest": event["generation_digest"],
                 "generation": generation.confirmed.generation}
            return digest(canonical({"head": h, "sha256": digest(canonical(h))}))
        sha = self._head["journal_digest"]
        matches = []
        for seq in range(self._head["sequence"], -1, -1):
            event = self._object("journal", sha)
            require(event["sequence"] == seq and event["format"] == FORMAT,
                    "reconciliation_receipt_chain")
            if event["operation"] == "reconcile_reply_v1" and unpack(event["args"]) == reply:
                require(seq > 0 and event["previous"] is not None,
                        "reconciliation_receipt_predecessor")
                predecessor = self._object("journal", event["previous"])
                require(predecessor["sequence"] == seq - 1, "reconciliation_receipt_predecessor")
                matches.append((head_for(predecessor, event["previous"]), head_for(event, sha)))
            sha = event["previous"]
        require(sha is None and len(matches) == 1, "reconciliation_receipt_chain")
        before, after = matches[0]
        require(self.head_sha256 == tip, "reconciliation_receipt_head_changed")
        return {"query_sha256": expected_query_sha256, "head_before": before, "head_after": after,
                "response_sha256": digest(reply["response"]),
                "result_sha256": None if reply["result"] is None else digest(reply["result"])}

    def record_reconciliation(self, operation, args):
        require(operation in {"reconcile_query_v1", "reconcile_reply_v1"}, "operation_unknown")
        return self._commit(operation, args)

    def reserve(self, request, *, decision_reference):
        """Persistir decisión e intención juntas, antes de cualquier posible envío externo."""
        return self._commit("reserve", {"request": encode_message(request),
                                        "decision_reference": decision_reference})

    def report(self, attempt_id, message, *, query=None):
        return self._commit("report", {"attempt_id": attempt_id, "message": encode_message(message),
                                       "query": None if query is None else encode_message(query)})

    def uncertain(self, attempt_id, reason_reference):
        return self._commit("uncertain", {"attempt_id": attempt_id, "reason_reference": reason_reference})

    def transition(self, service_id, transition, context):
        return self._commit("transition", {"service_id": service_id, "transition": transition, "context": context})

    def publish(self, *, expected_generation, reference, event):
        return self._commit("publish", {"expected_generation": expected_generation,
                                        "reference": reference, "event": event})

    def publish_analytical(self, *, expected_generation, reference, event, snapshot_sha256):
        """Anclar el archivo ya durable mediante la única publicación de HEAD."""
        return self._commit("publish_analytical_v1", {
            "expected_generation": expected_generation, "reference": reference,
            "event": event, "snapshot_sha256": snapshot_sha256})

    @property
    def analytical_validation(self):
        """Alcance efectivo, conservado después de abrir y reproducir el diario."""
        self._check()
        if self._semantic_state is not None:
            return "native_semantics_v1"
        return "execution_counters_v1" if self._counter_validation else "structural_only"

    @property
    def analytical_source_sha256(self):
        self._check()
        return self._semantic_source_sha256

    def preview_analytical_semantics(self, *, expected_generation, reference, event):
        """Pure candidate for this native publication; no archive or HEAD write."""
        self._check()
        require(self._semantic_state is not None, "semantic_initialization_required")
        from ardrec.coordination.native_analytical_contract import build_candidate
        require(reference not in self._generation_refs, "generation_reference_reused")
        candidate_state = _publish(self._state, expected_generation, reference, event)
        sources, pin = self._semantic_context
        candidate = build_candidate(candidate_state, **sources)
        require(candidate.source_sha256 == pin and candidate.complete_catalog is True,
                "semantic_candidate_source_invalid")
        return candidate

    def publish_analytical_semantics(self, *, expected_generation, reference, event,
                                     snapshot_sha256, expected_head=None):
        """Publish a preinstalled, source-replayed snapshot with the native receipt.

        Reviewed callers pin the exact journal HEAD, not just its generation.
        The optional keyword preserves compatibility with historical callers.
        """
        self._check()
        require(self._semantic_state is not None, "semantic_initialization_required")
        if expected_head is not None:
            _hash(expected_head)
            require(digest(self._head_raw) == expected_head, "semantic_publication_head_cas")
        return self._commit("publish_analytical_semantics_v1", {
            "expected_generation": expected_generation, "reference": reference,
            "event": event, "snapshot_sha256": snapshot_sha256,
            "semantic_source_sha256": self._semantic_source_sha256})

    def recover_structural_publication(self, *, expected_previous_head, expected_generation,
                                       reference, event, snapshot_sha256, expected_source):
        """Read back the exact last publication after reopening a durable store.

        No retry, reservation or write is performed. Only the current journal
        tip can establish the receipt. A later journal entry requires a fresh
        review, even if the generation number has not changed.
        """
        from ardrec.contracts import ND
        for pin in (expected_previous_head, snapshot_sha256, expected_source):
            _hash(pin)
        _index(expected_generation)
        self._check()
        require(self._semantic_state is not None, "semantic_initialization_required")
        head_pin = digest(self._head_raw)
        require(self._semantic_source_sha256 == expected_source and
                self._analytical_snapshot_sha256 == snapshot_sha256 and
                self._state.confirmed.generation == expected_generation + 1,
                "semantic_receipt_context")
        require(self._head["sequence"] > 0, "semantic_receipt_tip")
        tip = self._object("journal", self._head["journal_digest"])
        require(tip["operation"] == "publish_analytical_semantics_v1" and
                tip["sequence"] == self._head["sequence"] and
                tip["generation_digest"] == self._head["generation_digest"] and
                tip["state_sha256"] == digest(canonical(pack(self._state))),
                "semantic_receipt_tip")
        require(unpack(tip["args"]) == {
            "expected_generation": expected_generation, "reference": reference,
            "event": event, "snapshot_sha256": snapshot_sha256,
            "semantic_source_sha256": expected_source}, "semantic_receipt_arguments")
        previous = self._object("journal", tip["previous"])
        generation = self._object("generations", self._head["generation_digest"])
        require(previous["sequence"] == tip["sequence"] - 1 and
                previous["generation_digest"] == generation["previous"],
                "semantic_receipt_predecessor")
        prior = self._object("generations", previous["generation_digest"])
        prior_state = unpack(prior["state"])
        require(type(prior_state) is GlobalState and
                prior_state.confirmed.generation == expected_generation and
                prior_state.confirmed.record_id == self._record and
                prior_state.confirmed.configuration_sha256 == self._configuration and
                prior_state.execution_id == self._state.execution_id and
                prior["semantic_source_sha256"] == expected_source,
                "semantic_receipt_predecessor")
        previous_head = {"format": self._head_format, "record_id": self._record,
                         "configuration_sha256": self._configuration,
                         "sequence": previous["sequence"], "journal_digest": tip["previous"],
                         "generation_digest": previous["generation_digest"],
                         "generation": expected_generation}
        previous_raw = canonical({"head": previous_head, "sha256": digest(canonical(previous_head))})
        require(digest(previous_raw) == expected_previous_head, "semantic_receipt_previous_head")
        snapshot = self._validated_analytical()
        require(all(type(p.analysis.recalibrated_risk) is ND for p in snapshot.projections),
                "semantic_receipt_numeric_promotion")
        self._check()
        require(digest(self._head_raw) == head_pin, "semantic_receipt_changed")
        result = {"schema": "ardrec-al06-structural-publication-receipt-1",
                  "record_id": self._record, "execution_id": self._state.execution_id,
                  "configuration_sha256": self._configuration,
                  "generation": expected_generation + 1, "reference": reference, "event": event,
                  "previous_head_sha256": expected_previous_head, "head_sha256": head_pin,
                  "snapshot_sha256": snapshot_sha256, "source_sha256": expected_source,
                  "state_sha256": tip["state_sha256"], "journal_sha256": self._head["journal_digest"],
                  "confirmed_rf": None, "technical_truth_accredited": False,
                  "operational_dispatch": False, "p8": "NO-GO"}
        result["sha256"] = digest(canonical(result))
        return result

    def publish_analytical_counters(self, *, expected_generation, reference, event, snapshot_sha256):
        """Anclar y verificar contadores desde los recibos de la generación candidata."""
        return self._commit("publish_analytical_counters_v1", {
            "expected_generation": expected_generation, "reference": reference,
            "event": event, "snapshot_sha256": snapshot_sha256})

    def finish(self, outcome, reason_reference):
        return self._commit("finish", {"outcome": outcome, "reason_reference": reason_reference})

    def close(self):
        if not self._closed:
            require(os.getpid() != self._pid or threading.get_ident() == self._thread, "session_owner_mismatch")
            self._closed = True
            # Cerrar sin LOCK_UN evita liberar por error el bloqueo heredado tras fork.
            for fd in reversed(self._fds):
                os.close(fd)
            self._fds.clear()

    def __enter__(self):
        self._check()
        return self

    def __exit__(self, *exc):
        self.close()
