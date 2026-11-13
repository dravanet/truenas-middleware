"""Domain errors for the TCSI controller.

The gRPC servicer translates these into gRPC status codes.  Keeping the
domain layer free of grpc imports also keeps it importable when the grpc
runtime is not installed.
"""


class CSIError(Exception):
    """Base class for errors that are safe to report to a CSI client."""

    code = 'INTERNAL'


class InvalidArgument(CSIError):
    code = 'INVALID_ARGUMENT'


class NotFound(CSIError):
    code = 'NOT_FOUND'


class AlreadyExists(CSIError):
    code = 'ALREADY_EXISTS'


class FailedPrecondition(CSIError):
    code = 'FAILED_PRECONDITION'


class OutOfRange(CSIError):
    code = 'OUT_OF_RANGE'


class Unavailable(CSIError):
    code = 'UNAVAILABLE'


class Unauthenticated(CSIError):
    code = 'UNAUTHENTICATED'


class Internal(CSIError):
    code = 'INTERNAL'


class InvalidVolumeID(NotFound):
    """The volume id is not syntactically valid."""


class InvalidSnapshotID(NotFound):
    """The snapshot id is not syntactically valid."""


class UnsafeVolumeID(InvalidArgument):
    """The volume id references a dataset outside the configured roots."""
