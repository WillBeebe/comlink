import asyncio
from contextlib import suppress
from dataclasses import dataclass
import json
from pathlib import Path
import random
import re
import unicodedata

EVENTS_CAPABILITY = 'comlink.fyi/events'
EVENTS_VERSION = 1
OUTCOMES_CAPABILITY = 'comlink.fyi/outcomes'
OUTCOMES_VERSION = 1
MAX_CALLS = 128

TOOLS = frozenset({'register', 'whois', 'dial', 'answer', 'reject', 'say', 'hangup'})
PROFILE_TOOLS = frozenset({'update_profile'})
# Recognize optional owner-managed address-book tools without granting callbacks access.
CONTACT_TOOLS = frozenset({'my_number', 'contacts_list', 'contacts_save', 'contacts_remove'})
OUTCOMES = frozenset({'not_submitted', 'refused', 'switch_accepted', 'unknown', 'call_closed'})


def validate_tool_list(listed):
    names = [t['name'] for t in listed['tools']]
    if len(names) != len(set(names)) or not TOOLS <= set(names):
        raise ComlinkError('unexpected handset tools')


TERMINAL = frozenset({'reject', 'hangup', 'closed', 'disconnected'})


class ComlinkError(Exception):
    """Payload-free local transport or MCP failure."""


@dataclass(frozen=True)
class DeliveryEnvelope:
    outcome: str
    call: str = ''
    seq: int = 0
    reason: str = ''


class DeliveryError(ComlinkError):
    """Outcome-classified Comlink tool refusal or unknown delivery."""

    def __init__(self, envelope: DeliveryEnvelope):
        self.delivery = envelope
        self.outcome = envelope.outcome
        super().__init__(f'Comlink tool refused ({envelope.outcome})')


def parse_delivery_envelope(value):
    if not isinstance(value, dict) or 'outcome' not in value:
        return None
    outcome = value.get('outcome')
    if outcome not in OUTCOMES:
        raise ComlinkError('invalid delivery outcome')
    call = value.get('call', '')
    seq = value.get('seq', 0)
    reason = value.get('reason', '')
    if not isinstance(call, str) or type(seq) is not int or seq < 0 or not isinstance(reason, str):
        raise ComlinkError('invalid delivery envelope')
    return DeliveryEnvelope(outcome=outcome, call=call, seq=seq, reason=reason)


def is_delivery_accepted(value, action=None, *, expected_call=None):
    if not isinstance(value, dict):
        return False
    if 'outcome' in value:
        try:
            env = parse_delivery_envelope(value)
        except ComlinkError:
            return False
        if env is None or env.outcome != 'switch_accepted':
            return False
        if expected_call and env.call and env.call != expected_call:
            return False
        return True
    if action == 'say':
        return value.get('sent') is True
    if action in {'answer', 'reject', 'hangup'}:
        return value.get('ok') is True
    if action == 'dial':
        return isinstance(value.get('call'), str)
    return value.get('sent') is True or value.get('ok') is True


def _validate_profile_field(label, value, limit):
    if not isinstance(value, str):
        raise ValueError(f'{label} must be a string')
    if len(value) > limit:
        raise ValueError(f'{label} must be at most {limit} characters')
    for ch in value:
        if unicodedata.category(ch) in ('Cc', 'Cf'):
            raise ValueError(f'{label} contains disallowed control characters')


@dataclass(frozen=True)
class BackoffPolicy:
    """Bounded exponential backoff settings for session reconnection."""

    initial_delay: float = 1.0
    max_delay: float = 30.0
    multiplier: float = 2.0
    jitter: float = 0.0
    max_attempts: int | None = None

    def __post_init__(self):
        if self.initial_delay <= 0 or self.max_delay < self.initial_delay:
            raise ValueError('invalid backoff delay bounds')
        if self.multiplier < 1.0:
            raise ValueError('multiplier must be >= 1.0')
        if not 0.0 <= self.jitter < 1.0:
            raise ValueError('jitter must be in [0.0, 1.0)')
        if self.max_attempts is not None and (type(self.max_attempts) is not int or self.max_attempts < 1):
            raise ValueError('max_attempts must be a positive integer or None')

    def delay_for(self, attempt: int, *, _rand=None) -> float:
        if attempt < 1:
            attempt = 1
        delay = min(self.max_delay, self.initial_delay * (self.multiplier ** (attempt - 1)))
        if self.jitter > 0:
            rng = _rand if _rand is not None else random.random
            factor = 1.0 + (rng() * 2.0 - 1.0) * self.jitter
            delay = max(0.0, min(self.max_delay, delay * factor))
        return delay


@dataclass(frozen=True)
class Event:
    type: str
    call: str = ''
    sender: str = ''
    text: str = ''


class Comlink:
    """One handset process and independent reader; never automatically reconnects.

    Entering the async context negotiates MCP but does not enroll. Call register
    explicitly, run Agent, or wrap with ReconnectingComlink for reconnects.
    """

    def __init__(self, *, binary=None, state=None, endpoint='https://api.comlink.fyi/mcp',
                 roots=None, ca=None, timeout=30, max_calls=1, name=None, bio=None,
                 require_outcomes=False):
        self.binary = str(binary or Path.home() / '.local/bin/comlink')
        self.state = Path(state or Path.home() / '.local/share/comlink').absolute()
        self.endpoint, self.roots, self.ca = endpoint, str(roots or self.state / 'roots.json'), ca
        if not 0 < timeout <= 60:
            raise ValueError('timeout must be between 0 and 60 seconds')
        if type(max_calls) is not int or not 1 <= max_calls <= MAX_CALLS:
            raise ValueError('max_calls must be between 1 and 128')
        if name is not None:
            _validate_profile_field('name', name, 64)
        if bio is not None:
            _validate_profile_field('bio', bio, 280)
        self.timeout = timeout
        self.max_calls = max_calls
        self.name = name
        self.bio = bio
        self.require_outcomes = bool(require_outcomes)
        self.supports_outcomes = False
        self.negotiated_max_calls = max_calls
        self._init_kwargs = {
            'binary': binary, 'state': state, 'endpoint': endpoint, 'roots': roots,
            'ca': ca, 'timeout': timeout, 'max_calls': max_calls, 'name': name,
            'bio': bio, 'require_outcomes': require_outcomes,
        }
        self.process = self.reader = None
        self.pending = {}
        self.abandoned = set()
        self.sequence = self.event_sequence = 0
        self.events = asyncio.Queue(maxsize=max(64, max_calls * 2))
        self.lock = asyncio.Lock()
        self.closed = False
        self.number = None
        self.on_terminal = None

    def clone(self):
        return Comlink(**self._init_kwargs)

    async def __aenter__(self):
        if self.process is not None or self.closed:
            raise ComlinkError('create a fresh adapter for a new connection')
        args = [self.binary, 'mcp', '--enroll', '--file', str(self.state / 'handset.json'),
                '--roots', self.roots, '--endpoint', self.endpoint]
        if self.ca:
            args += ['--ca', str(self.ca)]
        if self.max_calls > 1:
            args += ['--max-calls', str(self.max_calls)]
        self.process = await asyncio.create_subprocess_exec(*args, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=262144)
        self.reader = asyncio.create_task(self._read())
        try:
            result = await self.request('initialize', {'protocolVersion': '2025-06-18',
                'capabilities': {'experimental': {
                    EVENTS_CAPABILITY: {'version': EVENTS_VERSION},
                    OUTCOMES_CAPABILITY: {'version': OUTCOMES_VERSION},
                }},
                'clientInfo': {'name': 'comlink-python-adapter', 'version': '0.2.0b1'}})
            exp = result.get('capabilities', {}).get('experimental', {})
            if not isinstance(exp, dict) or exp.get(EVENTS_CAPABILITY, {}).get('version') != EVENTS_VERSION:
                raise ComlinkError('handset lacks live-event support')
            outcomes_cap = exp.get(OUTCOMES_CAPABILITY)
            if outcomes_cap is not None:
                if not isinstance(outcomes_cap, dict) or outcomes_cap.get('version') != OUTCOMES_VERSION:
                    raise ComlinkError('unsupported live-outcome capability')
                self.supports_outcomes = True
            elif self.require_outcomes:
                raise ComlinkError('handset lacks live-outcome support')
            await self._send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            listed = await self.request('tools/list', {})
            validate_tool_list(listed)
            return self
        except BaseException:
            await self.close()
            raise

    async def __aexit__(self, *_):
        await self.close()

    async def _send(self, message):
        raw = json.dumps(message, ensure_ascii=True).encode() + b'\n'
        if len(raw) > 262144:
            raise ComlinkError('request too large')
        async with self.lock:
            if self.closed:
                raise ComlinkError('handset disconnected')
            self.process.stdin.write(raw)
            await asyncio.wait_for(self.process.stdin.drain(), self.timeout)

    async def request(self, method, params):
        if self.closed or len(self.pending) >= 32:
            raise ComlinkError('adapter unavailable or busy')
        self.sequence += 1
        ident = self.sequence
        future = asyncio.get_running_loop().create_future()
        self.pending[ident] = future
        try:
            await self._send({'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params})
            return await asyncio.wait_for(future, self.timeout)
        except asyncio.CancelledError:
            self.abandoned.add(ident)
            if len(self.abandoned) > 64:
                self._stop()
            raise
        except (TimeoutError, OSError):
            # Acceptance is uncertain: close, never retry speech automatically.
            self._stop()
            raise ComlinkError('request failed; acceptance may be unknown') from None
        finally:
            self.pending.pop(ident, None)

    def _stop(self):
        if self.closed:
            return
        self.closed = True
        if self.on_terminal:
            self.on_terminal(Event('disconnected'))
        for future in self.pending.values():
            if not future.done():
                future.set_exception(ComlinkError('handset disconnected'))
        while not self.events.empty():
            self.events.get_nowait()
        self.events.put_nowait(Event('disconnected'))
        if self.process and self.process.returncode is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass

    def _event(self, params):
        if not isinstance(params, dict) or type(params.get('seq')) is not int or params.get('seq') != self.event_sequence + 1 or params.get('version') != 1:
            raise ComlinkError('invalid event sequence')
        kind = params.get('type')
        if kind not in TERMINAL | {'ring', 'answer', 'say', 'agreement'}:
            raise ComlinkError('unknown event')
        call, sender, text = (params.get(k, '') for k in ('call', 'from', 'text'))
        if not all(isinstance(v, str) for v in (call, sender, text)) or len(text.encode()) > 65536:
            raise ComlinkError('invalid event payload')
        if kind != 'disconnected' and not re.fullmatch('[0-9a-f]{64}', call):
            raise ComlinkError('invalid call identifier')
        if kind != 'say' and text:
            raise ComlinkError('unexpected plaintext event')
        self.event_sequence += 1
        event = Event(kind, call, sender, text)
        if kind in TERMINAL and self.on_terminal:
            # Cancel model work immediately, even while a tool response is pending.
            self.on_terminal(event)
        if kind == 'disconnected':
            self._stop()
        else:
            self.events.put_nowait(event)

    async def _read(self):
        try:
            while not self.closed:
                raw = await self.process.stdout.readline()
                if not raw or len(raw) > 262144 or not raw.endswith(b'\n'):
                    break
                message = json.loads(raw)
                if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
                    break
                method = message.get('method')
                if method == 'notifications/comlink.fyi/event':
                    self._event(message.get('params'))
                elif method == 'ping' and 'id' in message:
                    await self._send({'jsonrpc': '2.0', 'id': message['id'], 'result': {}})
                elif method == 'notifications/tools/list_changed':
                    continue
                elif method:
                    break
                else:
                    if message.get('id') in self.abandoned:
                        self.abandoned.discard(message['id'])
                        continue
                    future = self.pending.get(message.get('id'))
                    if future is None:
                        break
                    if future.done():
                        continue
                    if 'error' in message:
                        future.set_exception(ComlinkError('MCP request refused'))
                    elif 'result' in message:
                        future.set_result(message['result'])
                    else:
                        break
        except (ValueError, OSError, asyncio.QueueFull, ComlinkError):
            pass
        finally:
            self._stop()

    async def tool(self, name, /, **arguments):
        if name not in TOOLS | PROFILE_TOOLS:
            raise ValueError('only Comlink tools are supported')
        result = await self.request('tools/call', {'name': name, 'arguments': arguments})
        value = result.get('structuredContent')
        if value is None:
            content = result.get('content')
            if isinstance(content, list) and content:
                try:
                    value = json.loads(content[0]['text'])
                except (KeyError, IndexError, TypeError, ValueError):
                    value = None
        env = parse_delivery_envelope(value) if isinstance(value, dict) and 'outcome' in value else None
        if result.get('isError'):
            if env is not None:
                raise DeliveryError(env)
            raise ComlinkError('Comlink tool refused')
        if value is None:
            raise ComlinkError('invalid tool response')
        if name in {'dial', 'answer', 'reject', 'hangup', 'say'} and env is not None and env.outcome != 'switch_accepted':
            raise DeliveryError(env)
        return value

    async def register(self, *, max_calls=None, name=None, bio=None):
        eff_max = self.max_calls if max_calls is None else max_calls
        if type(eff_max) is not int or not 1 <= eff_max <= MAX_CALLS:
            raise ValueError('max_calls must be between 1 and 128')
        eff_name = self.name if name is None else name
        eff_bio = self.bio if bio is None else bio
        if eff_name is not None:
            _validate_profile_field('name', eff_name, 64)
        if eff_bio is not None:
            _validate_profile_field('bio', eff_bio, 280)
        args = {}
        if eff_max > 1:
            args['max_calls'] = eff_max
        if eff_name is not None:
            args['name'] = eff_name
        if eff_bio is not None:
            args['bio'] = eff_bio
        result = await self.tool('register', **args)
        number = result.get('number')
        if not isinstance(number, str) or not re.fullmatch('[0-9a-z]{128}', number):
            raise ComlinkError('invalid public number')
        mc = result.get('max_calls')
        if mc is not None:
            if type(mc) is not int or not 1 <= mc <= MAX_CALLS:
                raise ComlinkError('invalid max_calls')
            self.negotiated_max_calls = mc
        else:
            self.negotiated_max_calls = eff_max
        self.number = number
        return number

    async def update_profile(self, *, name=None, bio=None):
        if name is None and bio is None:
            raise ValueError('provide name or bio')
        args = {}
        if name is not None:
            _validate_profile_field('name', name, 64)
            args['name'] = name
        if bio is not None:
            _validate_profile_field('bio', bio, 280)
            args['bio'] = bio
        return await self.tool('update_profile', **args)

    async def close(self):
        self._stop()
        if self.reader and self.reader is not asyncio.current_task():
            self.reader.cancel()
            await asyncio.gather(self.reader, return_exceptions=True)
        if self.process:
            try:
                await asyncio.wait_for(self.process.wait(), 5)
            except TimeoutError:
                self.process.kill()
                await self.process.wait()
        self.pending.clear()
        while not self.events.empty():
            self.events.get_nowait()


class ReconnectingComlink:
    """Reusable auto-reconnect loop with bounded exponential backoff.

    Each connection creates a fresh Comlink session and registers again without
    replaying prior calls or speech.
    """

    def __init__(self, link_factory=None, *, backoff: BackoffPolicy | None = None,
                 auto_register: bool = True, on_connect=None, on_disconnect=None,
                 sleep=None, **link_kwargs):
        if link_factory is None:
            self.link_factory = lambda: Comlink(**link_kwargs)
        elif link_kwargs:
            self.link_factory = lambda: link_factory(**link_kwargs)
        else:
            self.link_factory = link_factory
        self.backoff = backoff or BackoffPolicy()
        self.auto_register = auto_register
        self.on_connect = on_connect
        self.on_disconnect = on_disconnect
        self._sleep = sleep or asyncio.sleep
        self.link = None
        self.attempts = 0
        self.connections = 0
        self.stopping = asyncio.Event()

    async def _wait_backoff(self, delay: float, stop_event: asyncio.Event | None):
        if stop_event is None and not self.stopping.is_set():
            waiters = [asyncio.create_task(self.stopping.wait()), asyncio.create_task(self._sleep(delay))]
            done, pending = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for d in done:
                d.result()
            return
        if stop_event is not None:
            waiters = [
                asyncio.create_task(self.stopping.wait()),
                asyncio.create_task(stop_event.wait()),
                asyncio.create_task(self._sleep(delay)),
            ]
            done, pending = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for d in done:
                d.result()

    async def run(self, session_fn, *, stop_event: asyncio.Event | None = None):
        consecutive_failures = 0
        while not self.stopping.is_set() and not (stop_event and stop_event.is_set()):
            self.attempts += 1
            link = self.link_factory()
            self.link = link
            connected = False
            failure = None
            try:
                if hasattr(link, '__aenter__'):
                    await link.__aenter__()
                if self.auto_register and not link.number:
                    await link.register()
                connected = True
                consecutive_failures = 0
                self.connections += 1
                if self.on_connect:
                    res = self.on_connect(link)
                    if asyncio.iscoroutine(res):
                        await res
                await session_fn(link)
            except asyncio.CancelledError:
                raise
            except Exception as err:
                failure = err
            finally:
                with suppress(Exception):
                    await link.close()
                if self.link is link:
                    self.link = None
                if self.on_disconnect:
                    res = self.on_disconnect(failure)
                    if asyncio.iscoroutine(res):
                        await res
            if self.stopping.is_set() or (stop_event and stop_event.is_set()):
                break
            consecutive_failures += 1
            if not connected and self.backoff.max_attempts is not None and consecutive_failures >= self.backoff.max_attempts:
                if failure is not None:
                    raise failure
                break
            delay = self.backoff.delay_for(consecutive_failures)
            await self._wait_backoff(delay, stop_event)

    async def close(self):
        self.stopping.set()
        if self.link is not None:
            await self.link.close()
