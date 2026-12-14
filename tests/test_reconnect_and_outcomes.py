import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest

from comlink_adapter import (
    Action,
    Agent,
    BackoffPolicy,
    Comlink,
    ComlinkError,
    DeliveryEnvelope,
    DeliveryError,
    Event,
    MAX_CALLS,
    ReconnectingComlink,
    is_delivery_accepted,
    parse_delivery_envelope,
)
from comlink_adapter.managed import Receiver

PEER = 'b' * 128
SELF = 'c' * 128

FAKE_STDIO_HANDSET = r'''
import json, os, sys

mode = os.environ.get("COMLINK_TEST_MODE", "ok")
argv_file = os.environ.get("COMLINK_TEST_ARGV")
if argv_file:
    with open(argv_file, "w") as f:
        json.dump(sys.argv[1:], f)

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        caps = msg.get("params", {}).get("capabilities", {}).get("experimental", {})
        assert caps.get("comlink.fyi/events", {}).get("version") == 1
        assert caps.get("comlink.fyi/outcomes", {}).get("version") == 1
        exp = {"comlink.fyi/events": {"version": 1}}
        if mode == "bad_outcomes":
            exp["comlink.fyi/outcomes"] = {"version": 2}
        elif mode != "no_outcomes":
            exp["comlink.fyi/outcomes"] = {"version": 1}
        send({"jsonrpc": "2.0", "id": mid, "result": {"capabilities": {"experimental": exp}}})
    elif method == "tools/list":
        names = ["register", "whois", "dial", "answer", "reject", "say", "hangup", "update_profile"]
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": n} for n in names]}})
    elif method == "tools/call":
        params = msg["params"]
        name = params["name"]
        args = params.get("arguments", {})
        if name == "register":
            mc = args.get("max_calls", 1)
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "structuredContent": {"number": "c" * 128, "max_calls": mc, "name": args.get("name"), "bio": args.get("bio")}
            }})
        elif name == "update_profile":
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "structuredContent": {"updated": True, "introduction": {"name": args.get("name", ""), "bio": args.get("bio", "")}}
            }})
        elif name == "dial":
            call_id = "d" * 64
            if mode == "refuse_dial":
                send({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "structuredContent": {"outcome": "refused", "call": call_id, "seq": 1, "reason": "busy"}}})
            else:
                send({"jsonrpc": "2.0", "id": mid, "result": {"structuredContent": {"outcome": "switch_accepted", "call": call_id, "seq": 1}}})
        elif name in {"answer", "reject", "hangup", "say"}:
            if mode == "unknown_say" and name == "say":
                send({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "structuredContent": {"outcome": "unknown", "call": args["call"], "seq": 2, "reason": "timeout"}}})
            else:
                send({"jsonrpc": "2.0", "id": mid, "result": {"structuredContent": {"outcome": "switch_accepted", "call": args["call"], "seq": 2}}})
'''


class BackoffAndOutcomesTests(unittest.IsolatedAsyncioTestCase):
    def test_backoff_policy_exponential_bounds_and_validation(self):
        policy = BackoffPolicy(initial_delay=0.5, max_delay=5.0, multiplier=2.0)
        self.assertEqual([policy.delay_for(i) for i in range(1, 7)], [0.5, 1.0, 2.0, 4.0, 5.0, 5.0])
        jittered = BackoffPolicy(initial_delay=1.0, max_delay=4.0, multiplier=2.0, jitter=0.2)
        self.assertAlmostEqual(jittered.delay_for(1, _rand=lambda: 0.0), 0.8)
        self.assertAlmostEqual(jittered.delay_for(1, _rand=lambda: 1.0), 1.2)
        self.assertEqual(jittered.delay_for(5, _rand=lambda: 1.0), 4.0)
        for bad in (
            dict(initial_delay=0),
            dict(initial_delay=5, max_delay=1),
            dict(multiplier=0.5),
            dict(jitter=1.0),
            dict(max_attempts=0),
        ):
            with self.assertRaises(ValueError):
                BackoffPolicy(**bad)

    def test_delivery_envelope_parsing_and_legacy_compat(self):
        env = parse_delivery_envelope({'outcome': 'switch_accepted', 'call': 'a' * 64, 'seq': 3})
        self.assertEqual(env, DeliveryEnvelope(outcome='switch_accepted', call='a' * 64, seq=3, reason=''))
        self.assertIsNone(parse_delivery_envelope({'sent': True}))
        with self.assertRaises(ComlinkError):
            parse_delivery_envelope({'outcome': 'bogus'})

        self.assertTrue(is_delivery_accepted({'outcome': 'switch_accepted', 'call': 'a' * 64, 'seq': 1}, 'say', expected_call='a' * 64))
        self.assertFalse(is_delivery_accepted({'outcome': 'switch_accepted', 'call': 'b' * 64, 'seq': 1}, 'say', expected_call='a' * 64))
        self.assertFalse(is_delivery_accepted({'outcome': 'refused', 'call': 'a' * 64, 'reason': 'busy'}, 'say'))
        self.assertFalse(is_delivery_accepted({'outcome': 'unknown', 'call': 'a' * 64}, 'answer'))
        # Legacy payloads remain supported.
        self.assertTrue(is_delivery_accepted({'sent': True}, 'say'))
        self.assertTrue(is_delivery_accepted({'ok': True}, 'answer'))
        self.assertFalse(is_delivery_accepted({'ok': True}, 'say'))

    async def test_comlink_subprocess_outcomes_profile_and_max_calls_128(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / 'fake_handset.py'
            script.write_text(FAKE_STDIO_HANDSET)
            wrapper = root / 'handset_bin.sh'
            argv_file = root / 'argv.json'
            wrapper.write_text(f'#!/bin/sh\nexport COMLINK_TEST_ARGV="{argv_file}"\nexec "{sys.executable}" "{script}" "$@"\n')
            wrapper.chmod(0o755)

            async with Comlink(
                binary=wrapper, state=root / 'state', roots=root / 'roots.json',
                max_calls=MAX_CALLS, name='Alpha', bio='Encrypted helper', require_outcomes=True,
            ) as link:
                self.assertTrue(link.supports_outcomes)
                number = await link.register()
                self.assertEqual(number, SELF)
                self.assertEqual(link.negotiated_max_calls, 128)
                dial_res = await link.tool('dial', to=PEER)
                self.assertEqual(dial_res['outcome'], 'switch_accepted')
                say_res = await link.tool('say', call='d' * 64, text='hello')
                self.assertEqual(say_res['outcome'], 'switch_accepted')
                prof = await link.update_profile(bio='Updated bio')
                self.assertTrue(prof['updated'])

            argv = json.loads(argv_file.read_text())
            self.assertIn('--max-calls', argv)
            self.assertIn('128', argv)

            # Unsupported outcomes version fails fast; omitted outcomes fails when require_outcomes=True.
            bad_wrapper = root / 'bad_outcomes.sh'
            bad_wrapper.write_text(f'#!/bin/sh\nexport COMLINK_TEST_MODE="bad_outcomes"\nexec "{sys.executable}" "{script}" "$@"\n')
            bad_wrapper.chmod(0o755)
            with self.assertRaises(ComlinkError):
                async with Comlink(binary=bad_wrapper, state=root / 'state', roots=root / 'roots.json'):
                    pass

            refuse_wrapper = root / 'refuse.sh'
            refuse_wrapper.write_text(f'#!/bin/sh\nexport COMLINK_TEST_MODE="refuse_dial"\nexec "{sys.executable}" "{script}" "$@"\n')
            refuse_wrapper.chmod(0o755)
            async with Comlink(binary=refuse_wrapper, state=root / 'state', roots=root / 'roots.json') as link:
                await link.register()
                with self.assertRaises(DeliveryError) as ctx:
                    await link.tool('dial', to=PEER)
                self.assertEqual(ctx.exception.outcome, 'refused')
                self.assertEqual(ctx.exception.delivery.reason, 'busy')

        # Input validation on profile bounds and max_calls.
        with self.assertRaises(ValueError):
            Comlink(max_calls=129)
        with self.assertRaises(ValueError):
            Comlink(name='bad\nname')
        with self.assertRaises(ValueError):
            Comlink(bio='x' * 281)

    async def test_agent_max_calls_128_and_delivery_envelope_actions(self):
        class EnvelopeLink:
            def __init__(self):
                self.events = asyncio.Queue()
                self.number = SELF
                self.on_terminal = None
                self.closed = False
                self.sent = []

            async def register(self):
                return self.number

            async def tool(self, name, **args):
                self.sent.append((name, args))
                call = args.get('call', '')
                return {'outcome': 'switch_accepted', 'call': call, 'seq': len(self.sent)}

            def _stop(self):
                if not self.closed:
                    self.closed = True
                    if self.on_terminal:
                        self.on_terminal(Event('disconnected'))
                    self.events.put_nowait(Event('disconnected'))

            async def close(self):
                self._stop()

            def event(self, ev):
                if ev.type in {'hangup', 'closed', 'disconnected', 'reject'} and self.on_terminal:
                    self.on_terminal(ev)
                self.events.put_nowait(ev)

        link = EnvelopeLink()
        answered = []

        async def handler(event, context):
            if event.type == 'ring':
                answered.append(event.call)
                return [Action('answer'), Action('say', 'ack')]
            return []

        agent = Agent(link, handler, allowed_peers=[PEER], max_calls=128)
        task = asyncio.create_task(agent.run())
        await asyncio.sleep(0)

        # Open 16 concurrent circuits (strictly above legacy limit of 8) and verify all run!
        for i in range(16):
            cid = f'{i:064x}'
            link.event(Event('ring', cid, PEER))
        for _ in range(100):
            if len(answered) == 16 and len(link.sent) >= 32:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(len(answered), 16)
        self.assertEqual(len(agent.calls), 16)

        link._stop()
        await task

        # Exceeding configured max_calls=2 fails closed.
        link2 = EnvelopeLink()
        agent2 = Agent(link2, handler, allowed_peers=[PEER], max_calls=2)
        task2 = asyncio.create_task(agent2.run())
        await asyncio.sleep(0)
        link2.event(Event('ring', f'{1:064x}', PEER))
        link2.event(Event('ring', f'{2:064x}', PEER))
        link2.event(Event('ring', f'{3:064x}', PEER))
        with self.assertRaises(ComlinkError):
            await asyncio.wait_for(task2, 1)

    async def test_reconnecting_comlink_and_agent_exponential_backoff(self):
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)
            await asyncio.sleep(0)

        class FlakyLink:
            attempt_no = 0

            def __init__(self, mode):
                self.mode = mode
                self.events = asyncio.Queue()
                self.number = None
                self.on_terminal = None
                self.closed = False
                self.entered = False

            async def __aenter__(self):
                self.entered = True
                if self.mode == 'fail_connect':
                    raise ComlinkError('connect failed')
                return self

            async def register(self):
                self.number = SELF
                return SELF

            async def tool(self, name, **args):
                return {'outcome': 'switch_accepted', 'call': args.get('call', ''), 'seq': 1}

            def _stop(self):
                if not self.closed:
                    self.closed = True
                    if self.on_terminal:
                        self.on_terminal(Event('disconnected'))
                    self.events.put_nowait(Event('disconnected'))

            async def close(self):
                self._stop()

        modes = iter(['fail_connect', 'fail_connect', 'healthy_drop', 'fail_connect', 'healthy_stay'])
        stop = asyncio.Event()
        seen_links = []

        def factory():
            m = next(modes)
            return FlakyLink(m)

        async def session_fn(link):
            seen_links.append(link)
            if link.mode == 'healthy_drop':
                raise ComlinkError('stream lost')
            stop.set()

        rc = ReconnectingComlink(
            factory,
            backoff=BackoffPolicy(initial_delay=0.25, max_delay=1.0, multiplier=2.0),
            sleep=fake_sleep,
        )
        await asyncio.wait_for(rc.run(session_fn, stop_event=stop), 2)
        # 1st connect fail -> 0.25, 2nd connect fail -> 0.5, healthy_drop resets -> 0.25, fail after drop -> 0.5
        self.assertEqual(sleeps, [0.25, 0.5, 0.25, 0.5])
        self.assertEqual(rc.connections, 2)
        self.assertEqual(len(seen_links), 2)
        self.assertIsNot(seen_links[0], seen_links[1])

        # Agent.run_with_reconnect clears active calls on disconnect and stops cleanly.
        agent_sleeps = []

        async def agent_sleep(delay):
            agent_sleeps.append(delay)
            await asyncio.sleep(0)

        created = []
        agent_stop = asyncio.Event()

        def agent_factory():
            lk = FlakyLink('ok')
            created.append(lk)
            return lk

        async def noop_handler(event, context):
            return [Action('answer')] if event.type == 'ring' else []

        agent = Agent(None, noop_handler, allowed_peers=[PEER], max_calls=32)

        def on_connect(lk):
            if len(created) == 1:
                lk.events.put_nowait(Event('ring', 'a' * 64, PEER))
                lk.events.put_nowait(Event('disconnected'))
            else:
                agent_stop.set()
                lk.events.put_nowait(Event('disconnected'))

        await asyncio.wait_for(
            agent.run_with_reconnect(
                agent_factory,
                backoff=BackoffPolicy(initial_delay=0.5, max_delay=2.0, multiplier=2.0),
                stop_event=agent_stop,
                on_connect=on_connect,
                sleep=agent_sleep,
            ),
            2,
        )
        self.assertEqual(len(created), 2)
        self.assertEqual(agent_sleeps, [0.5])
        self.assertEqual(agent.calls, {})

    async def test_managed_receiver_accepts_outcomes_envelope(self):
        with tempfile.TemporaryDirectory() as tmp:
            # macOS may put the fixture under /var, a symlink to /private/var.
            r = Receiver({'state': Path(tmp).resolve()})

            class StubLink:
                async def tool(self, name, **args):
                    return {'outcome': 'switch_accepted', 'call': args['call'], 'seq': 7}

            r.link = StubLink()
            await r.say('a' * 64, 'hello')

            class BadLink:
                async def tool(self, name, **args):
                    return {'outcome': 'refused', 'call': args['call'], 'reason': 'busy'}

            r.link = BadLink()
            with self.assertRaises(Exception):
                await r.say('a' * 64, 'hello')


if __name__ == '__main__':
    unittest.main()
