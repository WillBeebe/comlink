-module('comlink_fari_multi_call_routing').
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

react('relay', 'say', _Word, _Previous) ->
    case _Word =:= _Previous of
        true ->
            {'refer', [6, 4, 7, 5, 7, 0]};
        false ->
            {'echo', _Word}
    end;
react(_, _, _, _) -> error(unknown_handler).

run() -> with_actors([{'hub', 'hub'}, {'circuit_a', 'relay'}, {'circuit_b', 'relay'}, {'circuit_c', 'relay'}], #{}).

perform(_Actors, _Deadline) ->
    Ticket_t_a = gen_server:send_request(maps:get('hub', _Actors), {send, maps:get('circuit_a', _Actors), 'say', [6, 1, 6, 12, 7, 0, 6, 8, 6, 1]}),
    Ticket_t_b = gen_server:send_request(maps:get('hub', _Actors), {send, maps:get('circuit_b', _Actors), 'say', [6, 2, 6, 5, 7, 4, 6, 1]}),
    Ticket_t_c = gen_server:send_request(maps:get('hub', _Actors), {send, maps:get('circuit_c', _Actors), 'say', [6, 7, 6, 1, 6, 13, 6, 13, 6, 1]}),
    {reply, {ok, Reply3}} = gen_server:wait_response(Ticket_t_c, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {reply, {ok, Reply4}} = gen_server:wait_response(Ticket_t_b, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {_, _Value_heard_b} = Reply4,
    {reply, {ok, Reply5}} = gen_server:wait_response(Ticket_t_a, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {_, _Value_heard_a} = Reply5,
    Ticket_t_a_dup = gen_server:send_request(maps:get('hub', _Actors), {send, maps:get('circuit_a', _Actors), 'say', _Value_heard_a}),
    Ticket_t_c_cross = gen_server:send_request(maps:get('hub', _Actors), {send, maps:get('circuit_c', _Actors), 'say', _Value_heard_b}),
    {reply, {ok, Reply8}} = gen_server:wait_response(Ticket_t_c_cross, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {reply, {ok, Reply9}} = gen_server:wait_response(Ticket_t_a_dup, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    [{'t_c', Reply3}, {'t_b', Reply4}, {'t_a', Reply5}, {'t_c_cross', Reply8}, {'t_a_dup', Reply9}].
