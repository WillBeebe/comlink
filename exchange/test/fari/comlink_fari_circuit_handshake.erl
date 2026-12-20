-module('comlink_fari_circuit_handshake').
-behaviour(gen_server).
-export([run/0, init/1, handle_call/3, handle_cast/2]).

init(Role) -> {ok, {Role, #{}}}.
handle_call({send, To, Kind, [_|_] = Word}, Ticket, State) ->
    gen_server:cast(To, {deliver, self(), Ticket, Kind, Word}),
    {noreply, State};
handle_call(_, _, State) -> {reply, {error, invalid_request}, State}.

handle_cast({deliver, Sender, Ticket, Kind, Word}, {Role, History}) ->
    Reply = react(Role, Kind, Word, maps:get(Sender, History, [])),
    gen_server:cast(Sender, {answered, Ticket, Reply}),
    {noreply, {Role, History#{Sender => Word}}};
handle_cast({answered, Ticket, Reply}, State) ->
    gen_server:reply(Ticket, {ok, Reply}),
    {noreply, State};
handle_cast(_, State) -> {noreply, State}.

with_actors([], Actors) -> perform(Actors, erlang:monotonic_time(millisecond) + 30000);
with_actors([{Name, Role}|Rest], Actors) ->
    {ok, Pid} = gen_server:start_link(?MODULE, Role, []),
    try with_actors(Rest, Actors#{Name => Pid})
    after gen_server:stop(Pid) end.

react('endpoint', 'say', _Word, _Previous) ->
    case _Word =:= _Previous of
        true ->
            {'refer', [7, 2, 6, 5, 7, 0, 6, 12, 6, 1, 7, 9]};
        false ->
            {'echo', _Word}
    end;

react('endpoint', 'teach', _Word, _Previous) ->
    case _Word =/= _Previous of
        true ->
            {'echo', _Word};
        false ->
            {'refer', [6, 1, 6, 3, 6, 11, 5, 15, 6, 4, 7, 5, 7, 0]}
    end;
react(_, _, _, _) -> error(unknown_handler).

run() -> with_actors([{'caller', 'caller'}, {'peer_caller', 'peer_caller'}, {'callee', 'endpoint'}], #{}).

perform(_Actors, _Deadline) ->
    Ticket_t_dial = gen_server:send_request(maps:get('caller', _Actors), {send, maps:get('callee', _Actors), 'say', [6, 4, 6, 9, 6, 1, 6, 12]}),
    {reply, {ok, Reply1}} = gen_server:wait_response(Ticket_t_dial, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {_, _Value_dial_reply} = Reply1,
    Ticket_t_replay = gen_server:send_request(maps:get('caller', _Actors), {send, maps:get('callee', _Actors), 'say', _Value_dial_reply}),
    {reply, {ok, Reply3}} = gen_server:wait_response(Ticket_t_replay, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    Ticket_t_peer = gen_server:send_request(maps:get('peer_caller', _Actors), {send, maps:get('callee', _Actors), 'say', [6, 4, 6, 9, 6, 1, 6, 12]}),
    {reply, {ok, Reply5}} = gen_server:wait_response(Ticket_t_peer, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    Ticket_t_ack = gen_server:send_request(maps:get('caller', _Actors), {send, maps:get('callee', _Actors), 'teach', [6, 1, 6, 3, 6, 3, 6, 5, 7, 0, 7, 4]}),
    {reply, {ok, Reply7}} = gen_server:wait_response(Ticket_t_ack, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    [{'t_dial', Reply1}, {'t_replay', Reply3}, {'t_peer', Reply5}, {'t_ack', Reply7}].
