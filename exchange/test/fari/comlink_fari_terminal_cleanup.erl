-module('comlink_fari_terminal_cleanup').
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

react('terminal', 'say', _Word, _Previous) ->
    case _Word =:= _Previous of
        true ->
            {'which', [7, 2, 6, 5, 7, 4, 7, 2, 7, 9]};
        false ->
            {'echo', _Word}
    end;

react('terminal', 'teach', _Word, _Previous) ->
    case _Word =:= _Previous of
        true ->
            {'refer', [6, 1, 6, 12, 7, 2, 6, 5, 6, 1, 6, 4, 7, 9, 5, 15, 6, 3, 6, 12, 6, 15, 7, 3, 6, 5, 6, 4]};
        false ->
            {'refer', [6, 3, 6, 12, 6, 15, 7, 3, 6, 5, 6, 4]}
    end;
react(_, _, _, _) -> error(unknown_handler).

run() -> with_actors([{'switch_host', 'switch_host'}, {'party_a', 'terminal'}, {'party_b', 'terminal'}], #{}).

perform(_Actors, _Deadline) ->
    Ticket_t_a_open = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_a', _Actors), 'say', [6, 15, 7, 0, 6, 5, 6, 14]}),
    Ticket_t_b_open = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_b', _Actors), 'say', [6, 15, 7, 0, 6, 5, 6, 14]}),
    {reply, {ok, Reply2}} = gen_server:wait_response(Ticket_t_a_open, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {_, _Value_a_word} = Reply2,
    {reply, {ok, Reply3}} = gen_server:wait_response(Ticket_t_b_open, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    Ticket_t_a_dup = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_a', _Actors), 'say', _Value_a_word}),
    {reply, {ok, Reply5}} = gen_server:wait_response(Ticket_t_a_dup, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    Ticket_t_a_close = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_a', _Actors), 'teach', [6, 8, 6, 1, 6, 14, 6, 7, 7, 5, 7, 0]}),
    {reply, {ok, Reply7}} = gen_server:wait_response(Ticket_t_a_close, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    Ticket_t_a_close_again = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_a', _Actors), 'teach', [6, 8, 6, 1, 6, 14, 6, 7, 7, 5, 7, 0]}),
    Ticket_t_b_close = gen_server:send_request(maps:get('switch_host', _Actors), {send, maps:get('party_b', _Actors), 'teach', [6, 8, 6, 1, 6, 14, 6, 7, 7, 5, 7, 0]}),
    {reply, {ok, Reply10}} = gen_server:wait_response(Ticket_t_b_close, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    {reply, {ok, Reply11}} = gen_server:wait_response(Ticket_t_a_close_again, max(0, _Deadline - erlang:monotonic_time(millisecond))),
    [{'t_a_open', Reply2}, {'t_b_open', Reply3}, {'t_a_dup', Reply5}, {'t_a_close', Reply7}, {'t_b_close', Reply10}, {'t_a_close_again', Reply11}].
