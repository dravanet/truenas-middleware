"""Tests for the middleware plugin wrapper.

``middlewared.plugins.tcsi`` normally pulls in the full middleware service
stack.  These tests stub ``middlewared.service`` so the plugin module can be
imported in isolation; they verify the lifecycle wiring and the two exposed
methods.
"""

import asyncio
import importlib
import sys
import types

import pytest


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def plugin(monkeypatch):
    service_module = types.ModuleType('middlewared.service')

    class Service:
        def __init__(self, middleware):
            self.middleware = middleware

    def accepts(*args, **kwargs):
        def wrap(function):
            return function
        return wrap

    service_module.Service = Service
    service_module.accepts = accepts

    monkeypatch.setitem(sys.modules, 'middlewared.service', service_module)
    monkeypatch.delitem(
        sys.modules, 'middlewared.plugins.tcsi', raising=False,
    )
    module = importlib.import_module('middlewared.plugins.tcsi')
    yield module
    sys.modules.pop('middlewared.plugins.tcsi', None)


class FakeServer:
    def __init__(self):
        self.started = 0
        self.reloaded = 0
        self.stopped = 0

    def status(self):
        return {'state': 'running'}

    async def start(self):
        self.started += 1

    async def reload(self):
        self.reloaded += 1

    async def stop(self):
        self.stopped += 1


class FakeMiddleware:
    def __init__(self, service):
        self.service = service
        self.lookups = []

    def get_service(self, name):
        self.lookups.append(name)
        return self.service


def test_plugin_namespace(plugin):
    assert plugin.TCSIService.Config.namespace == 'tcsi'


def test_plugin_status_and_reload(plugin):
    service = plugin.TCSIService(FakeMiddleware(None))
    fake = FakeServer()
    service.tcsi_server = fake

    assert run(service.status()) == {'state': 'running'}
    assert run(service.reload()) == {'state': 'running'}
    assert fake.reloaded == 1


def test_plugin_setup_starts_listener(plugin):
    service = plugin.TCSIService(FakeMiddleware(None))
    fake = FakeServer()
    service.tcsi_server = fake
    middleware = FakeMiddleware(service)

    run(plugin.setup(middleware))

    assert middleware.lookups == ['tcsi']
    assert fake.started == 1


def test_plugin_terminate_stops_listener(plugin):
    service = plugin.TCSIService(FakeMiddleware(None))
    fake = FakeServer()
    service.tcsi_server = fake

    run(service.terminate())

    assert fake.stopped == 1
