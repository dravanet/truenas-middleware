#!/usr/bin/env python3
"""Regenerate the vendored CSI Python protobuf stubs.

The stubs in this directory were generated with::

    grpcio-tools==1.84.0

The compiler bundled with grpcio-tools 1.84.0 generates the protobuf stubs
with ``Protobuf Python Version: 7.35.1``.  The middleware runtime provides
``py314-protobuf-7.36.2`` (``grpcio>=1.84.0``); code in this package targets
that runtime and does not need compatibility with older protobuf releases.

Install those versions into a virtualenv and run this script.  The vendored
``csi.proto`` is from ``container-storage-interface/spec`` tag ``v1.13.0``.
The generated ``csi_pb2_grpc.py`` import is rewritten to a package-relative
import so the stubs can live inside ``middlewared.tcsi.proto``.
"""

import pathlib
import subprocess
import sys


HERE = pathlib.Path(__file__).resolve().parent


def main():
    subprocess.run(
        [
            sys.executable,
            '-m',
            'grpc_tools.protoc',
            f'-I{HERE}',
            f'--python_out={HERE}',
            f'--grpc_python_out={HERE}',
            str(HERE / 'csi.proto'),
        ],
        check=True,
    )

    grpc_stub = HERE / 'csi_pb2_grpc.py'
    original = 'import csi_pb2 as csi__pb2'
    replacement = 'from . import csi_pb2 as csi__pb2'
    text = grpc_stub.read_text()
    if replacement not in text:
        if original not in text:
            raise SystemExit(
                f'{grpc_stub} does not contain the expected import'
            )
        grpc_stub.write_text(text.replace(original, replacement, 1))

    print(f'Generated stubs in {HERE}')


if __name__ == '__main__':
    main()
