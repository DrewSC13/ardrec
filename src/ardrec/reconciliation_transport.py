"""Intercambiar una consulta durable por un canal Unix de uso exclusivo."""

import math
import socket
import time

from ardrec.peer_identity import PeerError, authenticate_peer
from ardrec.live_peer import LivePeerGuard
from ardrec.frozen_reconciliation import FrozenReconciliation, BindingError
from ardrec.protocol_rejection_archive import ProtocolRejectionArchive, ArchivedRejection, complete_with_archive
from ardrec.messages import MessageError, decode_message, encode_message
from ardrec.reconciliation import ReconciliationError, complete_query, inspect_recovery
from ardrec.transport import FrameError, read_frame, write_frame


class ExchangeError(ValueError):
    """Fallo de transporte; no acredita ausencia, rechazo ni terminación."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"Intercambio incompleto: {code}")


class _DeadlineStream:
    def __init__(self, connection, deadline):
        self.connection = connection
        self.deadline = deadline

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Plazo de intercambio agotado")
        self.connection.settimeout(remaining)

    def read(self, size):
        self.remaining()
        return self.connection.recv(size)

    def write(self, data):
        self.remaining()
        return self.connection.send(data)

    def flush(self):
        self.remaining()


def _message(stream):
    raw = read_frame(stream).encode("utf-8")
    message = decode_message(raw)
    if message["schema_version"] != "2.0" or encode_message(message) != raw:
        raise ExchangeError("noncanonical_or_version")
    return raw, message


def exchange_query(store, connection, *, expected_peer=None, timeout=10.0, _live_peer=None, _rejection_archive=None, _technical_head_before=None, _binding=None):
    """Consumir y cerrar el socket; confirmar únicamente una respuesta completa.

    El llamador fija expected_peer desde su política y proporciona un socket exclusivo.
    Se verifica la identidad antes de acceder al diario o enviar mensajes.
    La consulta debe estar abierta en el diario. No se crea ni reenvía un intento.
    """
    if not isinstance(connection, socket.socket):
        raise ExchangeError("unix_stream_required")
    try:
        if connection.family != socket.AF_UNIX or connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_TYPE
        ) != socket.SOCK_STREAM:
            raise ExchangeError("unix_stream_required")
        if type(timeout) not in (int, float) or not 0 < timeout <= 60 or not math.isfinite(timeout):
            raise ExchangeError("invalid_timeout")
        authenticate_peer(connection, expected_peer)
        if _live_peer is not None:
            if type(_live_peer) is not LivePeerGuard:
                raise ExchangeError("live_peer_required")
            _live_peer.begin(connection)
        stream = _DeadlineStream(connection, time.monotonic() + timeout)
        decision = inspect_recovery(store)
        if decision.action != "QUERY_INCOMPLETE" or decision.open_query is None:
            raise ExchangeError("open_query_required")
        query = decision.open_query
        if _live_peer is not None:
            _live_peer.bind_query(connection, store, query)
        if _binding is not None:
            if type(_binding) is not FrozenReconciliation or _live_peer is None:
                raise ExchangeError("binding_required")
            _binding.check(store, query)
        # El medio cierre delimita una consulta; cualquier byte adicional se rechaza.
        write_frame(stream, query.decode("utf-8"))
        connection.shutdown(socket.SHUT_WR)
        response, message = _message(stream)
        if message["message_type"] != "attempt_status_result":
            raise ExchangeError("status_response_required")
        result = None
        if message["payload"]["snapshot"]["result"]["status"] == "DISPONIBLE":
            result, _ = _message(stream)
        if stream.read(1):
            raise ExchangeError("trailing_bytes")
        stream.remaining()
        # La correlación y la publicación durable se realizan juntas, después del EOF.
        if _live_peer is not None:
            _live_peer.bind_query(connection, store, query)
            stream.remaining()
        if _binding is not None:
            _binding.check(store, query)
            stream.remaining()
        if _rejection_archive is not None:
            return complete_with_archive(store, query, response, result=result,
                                         archive=_rejection_archive, technical_head_before=_technical_head_before)
        return complete_query(store, query, response, result=result)
    except BindingError as error:
        raise ExchangeError(str(error)) from error
    except ArchivedRejection as error:
        raise ExchangeError('invalid_response' if error.archive_reference is not None else 'rejection_retention_failed') from error
    except PeerError as error:
        raise ExchangeError(error.code) from error
    except TimeoutError as error:
        raise ExchangeError("timeout") from error
    except (OSError, EOFError) as error:
        raise ExchangeError("connection_incomplete") from error
    except (MessageError, FrameError, ReconciliationError) as error:
        raise ExchangeError("invalid_response") from error
    finally:
        connection.close()


def exchange_verified_query(store, connection, *, live_peer, timeout=10.0, rejection_archive=None, technical_head_before=None, binding=None):
    """Strict local reconciliation; a live guard is mandatory, never dispatch authority."""
    if type(live_peer) is not LivePeerGuard:
        if isinstance(connection, socket.socket):
            connection.close()
        raise ExchangeError("live_peer_required")
    if rejection_archive is not None and type(rejection_archive) is not ProtocolRejectionArchive:
        if isinstance(connection, socket.socket):
            connection.close()
        raise ExchangeError('rejection_archive_type')
    return exchange_query(store, connection, expected_peer=live_peer.expected_peer,
                          timeout=timeout, _live_peer=live_peer, _rejection_archive=rejection_archive,
                          _technical_head_before=technical_head_before, _binding=binding)
