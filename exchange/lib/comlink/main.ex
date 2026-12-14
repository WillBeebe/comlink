defmodule Comlink.Limits do
  @defaults %{switch_rps: 1_024, agent_rps: 60, call_rps: 60, max_sessions: 1_024, max_calls_per_agent: 128}

  def load! do
    for {key, default} <- @defaults do
      name = "COMLINK_" <> String.upcase(Atom.to_string(key))

      value =
        case System.get_env(name) do
          nil ->
            default

          "" ->
            default

          raw ->
            case Integer.parse(raw) do
              {n, ""} when n >= 1 and n <= 1_000_000 ->
                n

              _ ->
                raise ArgumentError, "invalid " <> name
            end
        end

      :persistent_term.put({__MODULE__, key}, value)
    end

    :ok
  end

  def get(key), do: :persistent_term.get({__MODULE__, key}, Map.fetch!(@defaults, key))
end

defmodule Comlink.Admission do
  # Integer token buckets: one request costs 1,000 units, and a budget of N
  # requests replenishes N units per millisecond. Bursts stay bounded even
  # across clock-second boundaries. Nothing is retained about packet bodies.
  def new(limit, now \\ System.monotonic_time(:millisecond)), do: {limit * 1_000, now}

  def take({remaining, updated}, limit, now \\ System.monotonic_time(:millisecond)) do
    available = min(limit * 1_000, remaining + max(now - updated, 0) * limit)

    if available >= 1_000,
      do: {:ok, {available - 1_000, now}},
      else: {:limited, {available, now}}
  end

  def class(%{"type" => kind}) when kind in ["hangup", "reject"], do: :terminal
  def class(_), do: :ordinary
end

defmodule Comlink.Codec.Worker do
  use GenServer
  def start_link(path), do: GenServer.start_link(__MODULE__, path)

  def init(path) do
    port =
      Port.open({:spawn_executable, path}, [
        :binary,
        {:args, ["codec"]},
        {:line, 262_144},
        :exit_status
      ])

    {:ok, port}
  end

  def handle_info({port, {:exit_status, _}}, port), do: {:stop, :codec_down, port}

  def handle_cast({:validate, payload, from}, port) do
    Port.command(port, JSON.encode!(payload) <> "\n")

    receive do
      {^port, {:data, {:eol, line}}} ->
        GenServer.reply(from, JSON.decode!(line))
        {:noreply, port}

      {^port, {:data, {:noeol, _}}} ->
        {:stop, :oversized_codec_frame, port}

      {^port, {:exit_status, _}} ->
        {:stop, :codec_down, port}
    after
      4_000 -> {:stop, :codec_timeout, port}
    end
  end
end

defmodule Comlink.Codec do
  use GenServer
  defp limits, do: %{ordinary: Comlink.Limits.get(:switch_rps), terminal: 128}
  def start_link(path), do: GenServer.start_link(__MODULE__, path, name: __MODULE__)
  def check(payload), do: GenServer.call(__MODULE__, payload, 5_000)

  def init(path) do
    count =
      case System.get_env("COMLINK_CODEC_WORKERS") do
        nil ->
          min(System.schedulers_online(), 32)

        raw ->
          case Integer.parse(raw) do
            {n, ""} when n >= 1 and n <= 64 -> n
            _ -> raise ArgumentError, "invalid COMLINK_CODEC_WORKERS"
          end
      end

    workers =
      for _ <- 1..count do
        {:ok, pid} = Comlink.Codec.Worker.start_link(path)
        pid
      end

    {:ok,
     %{
       workers: List.to_tuple(workers),
       budgets: Map.new(limits(), fn {kind, limit} -> {kind, Comlink.Admission.new(limit)} end)
     }}
  end

  def handle_call(payload, from, s) do
    kind = Comlink.Admission.class(payload[:packet])
    {admission, budget} = Comlink.Admission.take(s.budgets[kind], limits()[kind])
    s = %{s | budgets: Map.put(s.budgets, kind, budget)}

    case admission do
      :limited ->
        {:reply, %{"error" => "exchange rate exceeded"}, s}

      :ok ->
        # The service-wide attempt budget stays global, not multiplied by workers.
        key = get_in(payload, [:packet, "call"]) || get_in(payload, [:state, "id"]) || payload
        worker = elem(s.workers, :erlang.phash2(key, tuple_size(s.workers)))
        GenServer.cast(worker, {:validate, payload, from})
        {:noreply, s}
    end
  end
end

defmodule Comlink.Call do
  use GenServer
  def start_link(state), do: GenServer.start_link(__MODULE__, state)

  def child_spec(state),
    do: %{id: make_ref(), start: {__MODULE__, :start_link, [state]}, restart: :temporary}

  def init(state) do
    Process.send_after(self(), :expire, 30_000)
    Process.send_after(self(), :lifetime, 3_600_000)

    {:ok,
     %{
       nex: state,
       ordinary: Comlink.Admission.new(Comlink.Limits.get(:call_rps)),
       terminal:
         Map.new([state["caller"]["number"], state["callee"]["number"]], fn number ->
           {number, Comlink.Admission.new(4)}
         end)
     }}
  end

  def handle_call({:packet, packet}, _from, s) do
    {admission, s} = admit(packet, s)

    if admission == :limited do
      {:reply, %{"error" => "call rate exceeded"}, s}
    else
      case Comlink.Codec.check(%{op: "apply", state: s.nex, packet: packet}) do
        %{"result" => state} ->
          next = %{s | nex: state}

          if state["phase"] in ["closed", "rejected"] do
            {:stop, :normal, %{"result" => state}, next}
          else
            {:reply, %{"result" => state}, next}
          end

        error ->
          {:reply, error, s}
      end
    end
  end

  # Requests arrive from the switch in wire order. Each circuit processes its
  # own queue; the switch never waits for another circuit's cryptography.
  def handle_cast({:forward, ref, packet, switch, receiver}, s) do
    case handle_call({:packet, packet}, nil, s) do
      {:reply, result, next} ->
        send(switch, {:forwarded, ref, result, packet, receiver})
        {:noreply, next}

      {:stop, reason, result, next} ->
        send(switch, {:forwarded, ref, result, packet, receiver})
        {:stop, reason, next}
    end
  end

  defp admit(packet, s) do
    case Comlink.Admission.class(packet) do
      :ordinary ->
        {result, budget} = Comlink.Admission.take(s.ordinary, Comlink.Limits.get(:call_rps))
        {result, %{s | ordinary: budget}}

      :terminal ->
        # Each endpoint retains cleanup capacity if its peer sends bad terminal
        # packets. The switch checks membership before reaching this process.
        {result, budget} = Comlink.Admission.take(s.terminal[packet["from"]], 4)
        {result, %{s | terminal: Map.put(s.terminal, packet["from"], budget)}}
    end
  end

  def handle_info(:expire, %{nex: %{"phase" => "ringing"}} = s), do: {:stop, :normal, s}
  def handle_info(:expire, s), do: {:noreply, s}
  def handle_info(:lifetime, s), do: {:stop, :normal, s}
end

defmodule Comlink.Switch do
  use GenServer

  defp limits, do: %{ordinary: Comlink.Limits.get(:agent_rps), terminal: 4}
  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  def init(_),
    do:
      {:ok,
       %{
         sessions: %{},
         numbers: %{},
         calls: %{},
         busy: %{},
         max_calls: %{},
         monitors: %{},
         seen: %{},
         budgets: %{},
         pending: %{},
         pending_calls: %{}
       }}

  # Main submits in input order but waits only for dispatch, not completion.
  def handle_call({:dispatch, %{"id" => id} = request}, _from, s) do
    case handle_call(request, {:wire, id}, s) do
      {:reply, result, next} ->
        reply({:wire, id}, result)
        {:reply, :ok, next}

      {:noreply, next} ->
        {:reply, :ok, next}
    end
  end

  def handle_call(%{"op" => "register", "session" => session, "credential" => c} = req, _from, s) do
    requested_max = Map.get(req, "max_calls", 1)

    cond do
      not is_integer(requested_max) or requested_max < 1 or requested_max > 128 ->
        {:reply, %{"error" => "invalid max_calls"}, s}

      map_size(s.sessions) >= Comlink.Limits.get(:max_sessions) ->
        {:reply, %{"error" => "session capacity"}, s}

      Map.has_key?(s.sessions, session) or Map.has_key?(s.numbers, c["number"]) ->
        {:reply, %{"error" => "already registered"}, s}

      true ->
        effective_max = min(requested_max, Comlink.Limits.get(:max_calls_per_agent))

        {:reply, %{"result" => %{"registered" => c["number"], "max_calls" => effective_max}},
         %{
           s
           | sessions: Map.put(s.sessions, session, c),
             numbers: Map.put(s.numbers, c["number"], session),
             max_calls: Map.put(s.max_calls, c["number"], effective_max),
             seen: Map.put(s.seen, session, MapSet.new()),
             budgets:
               Map.put(
                 s.budgets,
                 session,
                 Map.new(limits(), fn {kind, limit} ->
                   {kind, Comlink.Admission.new(limit)}
                 end)
               )
         }}
    end
  end

  def handle_call(%{"op" => "whois", "number" => number}, _from, s) do
    session = s.numbers[number]

    result =
      if session, do: %{online: true, credential: s.sessions[session]}, else: %{online: false}

    {:reply, %{"result" => result}, s}
  end

  def handle_call(%{"op" => "disconnect", "session" => session}, _from, s) do
    case s.sessions[session] do
      nil ->
        {:reply, %{"result" => %{}}, s}

      c ->
        active_ids = MapSet.to_list(active_call_ids(s.busy, c["number"]))

        s =
          Enum.reduce(active_ids, s, fn id, acc ->
            acc =
              case acc.calls[id] do
                nil ->
                  acc

                call ->
                  if ref = Map.get(call, :ref) do
                    Process.demonitor(ref, [:flush])
                    %{acc | monitors: Map.delete(acc.monitors, ref)}
                  else
                    acc
                  end
                  |> tap(fn _ -> Process.exit(call.pid, :shutdown) end)
              end

            # Fence before acknowledging disconnect, including completions
            # already in this mailbox after a canceled gateway operation.
            close_call(acc, id)
          end)

        {:reply, %{"result" => %{}},
         %{
           s
           | sessions: Map.delete(s.sessions, session),
             numbers: Map.delete(s.numbers, c["number"]),
             max_calls: Map.delete(s.max_calls, c["number"]),
             seen: Map.delete(s.seen, session),
             budgets: Map.delete(s.budgets, session)
         }}
    end
  end

  def handle_call(
        %{"op" => "packet", "session" => session, "epoch" => epoch, "packet" => p},
        from,
        s
      ) do
    c = s.sessions[session]

    cond do
      is_nil(c) or c["number"] != p["from"] ->
        {:reply, %{"error" => "unregistered sender"}, s}

      true ->
        kind = Comlink.Admission.class(p)
        {admission, budget} = Comlink.Admission.take(s.budgets[session][kind], limits()[kind])
        s = put_in(s, [:budgets, session, kind], budget)

        cond do
          admission == :limited -> {:reply, %{"error" => "session rate exceeded"}, s}
          p["type"] == "dial" -> dial(c, p, session, epoch, s)
          true -> forward(p, from, s)
        end
    end
  end

  def handle_call(_, _from, s), do: {:reply, %{"error" => "unknown operation"}, s}

  defp dial(c, p, session, epoch, s) do
    receiver = s.numbers[p["to"]]

    cond do
      p["epoch"] != epoch ->
        {:reply, %{"error" => "wrong session epoch"}, s}

      MapSet.member?(s.seen[session], p["call"]) ->
        {:reply, %{"error" => "circuit already used"}, s}

      MapSet.size(s.seen[session]) >= 4096 ->
        {:reply, %{"error" => "session circuit limit; reconnect"}, s}

      is_nil(receiver) ->
        {:reply, %{"error" => "no answer: offline"}, s}

      MapSet.size(active_call_ids(s.busy, p["from"])) >= agent_max_calls(s, p["from"]) ||
          MapSet.size(active_call_ids(s.busy, p["to"])) >= agent_max_calls(s, p["to"]) ->
        {:reply, %{"error" => "busy"}, s}

      s.calls[p["call"]] ->
        {:reply, %{"error" => "call already exists"}, s}

      true ->
        case Comlink.Codec.check(%{
               op: "open",
               caller: c,
               callee: s.sessions[receiver],
               packet: p
             }) do
          %{"result" => state} ->
            {:ok, pid} = DynamicSupervisor.start_child(Comlink.Calls, {Comlink.Call, state})
            ref = Process.monitor(pid)
            call = %{pid: pid, ref: ref, from: p["from"], to: p["to"]}
            emit(receiver, %{type: "ring", packet: p, state: state})

            {:reply, %{"result" => state},
             %{
               s
               | calls: Map.put(s.calls, p["call"], call),
                 busy: s.busy |> put_busy(p["from"], p["call"]) |> put_busy(p["to"], p["call"]),
                 monitors: Map.put(s.monitors, ref, p["call"]),
                 seen: Map.update!(s.seen, session, &MapSet.put(&1, p["call"]))
             }}

          error ->
            {:reply, error, s}
        end
    end
  end

  defp forward(p, from, s) do
    sender = p["from"]

    case s.calls[p["call"]] do
      nil ->
        {:reply, %{"error" => "circuit closed or missing"}, s}

      call when sender not in [call.from, call.to] ->
        {:reply, %{"error" => "not a circuit participant"}, s}

      call ->
        limit = if Comlink.Admission.class(p) == :terminal, do: 65_536, else: 65_408

        refs = Map.get(s.pending_calls, p["call"], MapSet.new())
        call_limit = if Comlink.Admission.class(p) == :terminal, do: 40, else: 32

        if map_size(s.pending) >= limit or MapSet.size(refs) >= call_limit do
          {:reply, %{"error" => "exchange pending capacity"}, s}
        else
          ref = make_ref()
          GenServer.cast(call.pid, {:forward, ref, p, self(), s.numbers[p["to"]]})

          {:noreply,
           %{
             s
             | pending: Map.put(s.pending, ref, {from, p["call"]}),
               pending_calls: Map.put(s.pending_calls, p["call"], MapSet.put(refs, ref))
           }}
        end
    end
  end

  def handle_info({:forwarded, ref, result, p, receiver}, s) do
    case Map.pop(s.pending, ref) do
      {nil, _} ->
        {:noreply, s}

      {{from, call}, pending} ->
        result =
          case result do
            %{"result" => state} ->
              emit(receiver, %{
                type: p["type"],
                packet: p,
                state: if(p["type"] in ["say", "agree"], do: nil, else: state)
              })

              %{"result" => Map.take(state, ["id", "phase", "head", "sequences"])}

            error ->
              error
          end

        reply(from, result)
        refs = MapSet.delete(Map.fetch!(s.pending_calls, call), ref)

        pending_calls =
          if MapSet.size(refs) == 0,
            do: Map.delete(s.pending_calls, call),
            else: Map.put(s.pending_calls, call, refs)

        {:noreply, %{s | pending: pending, pending_calls: pending_calls}}
    end
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, s) do
    {id, monitors} = Map.pop(s.monitors, ref)
    {:noreply, close_call(%{s | monitors: monitors}, id)}
  end

  defp close_call(s, id) do
    # Cleanup touches this circuit's bounded pending set, never every request
    # across the service. Mass disconnect therefore does not scan quadratically.
    refs = Map.get(s.pending_calls, id, MapSet.new())

    pending =
      Enum.reduce(refs, s.pending, fn ref, pending ->
        case Map.pop(pending, ref) do
          {nil, pending} ->
            pending

          {{from, _}, pending} ->
            reply(from, %{"error" => "circuit closed"})
            pending
        end
      end)

    s = %{s | pending: pending, pending_calls: Map.delete(s.pending_calls, id)}

    case Map.pop(s.calls, id) do
      {nil, _} ->
        s

      {call, calls} ->
        for number <- [call.from, call.to],
            do: emit(s.numbers[number], %{type: "closed", call: id})

        %{s | calls: calls, busy: s.busy |> drop_busy(call.from, id) |> drop_busy(call.to, id)}
    end
  end

  defp active_call_ids(busy, number) do
    case Map.get(busy, number) do
      nil -> MapSet.new()
      %MapSet{} = set -> set
      id when is_binary(id) -> MapSet.new([id])
    end
  end

  defp put_busy(busy, number, call_id) do
    Map.put(busy, number, MapSet.put(active_call_ids(busy, number), call_id))
  end

  defp drop_busy(busy, number, call_id) do
    next = MapSet.delete(active_call_ids(busy, number), call_id)
    if MapSet.size(next) == 0, do: Map.delete(busy, number), else: Map.put(busy, number, next)
  end

  defp agent_max_calls(s, number) do
    req = Map.get(s.max_calls, number, 1)
    min(req, Comlink.Limits.get(:max_calls_per_agent))
  end

  defp reply({:wire, id}, result), do: Comlink.Wire.write(Map.put(result, "id", id))
  defp reply(from, result), do: GenServer.reply(from, result)

  defp emit(nil, _event), do: :ok
  defp emit(session, event), do: Comlink.Wire.write(%{event: event, session: session})
end

defmodule Comlink.Wire do
  @moduledoc false
  @key {__MODULE__, :port}

  # The executable uses -noinput so the terminal I/O server never reads fd 0.
  # One line-framed binary port owns the bridge, with no terminal editing or
  # Unicode conversion. Port.command preserves write order and backpressure.
  def open do
    if :init.get_argument(:noinput) == :error, do: raise("binary bridge requires -noinput")
    port = Port.open({:fd, 0, 1}, [:binary, :eof, {:line, 262_144}])
    :persistent_term.put(@key, port)
    port
  end

  def write(value) do
    line = [JSON.encode_to_iodata!(value), "\n"]

    case :persistent_term.get(@key, :stdio) do
      :stdio -> IO.write(line)
      port -> true = Port.command(port, line)
    end
  end

  def read(port) do
    receive do
      {^port, {:data, {:eol, line}}} -> {:ok, line}
      {^port, {:data, {:noeol, _}}} -> exit(:oversized_bridge_frame)
      {^port, :eof} -> :eof
    end
  end
end

defmodule Comlink.Main do
  def main([codec]) do
    Logger.configure(level: :emergency)
    Comlink.Limits.load!()
    port = Comlink.Wire.open()

    {:ok, _} =
      Supervisor.start_link(
        [
          {Comlink.Codec, codec},
          {DynamicSupervisor, strategy: :one_for_one, name: Comlink.Calls},
          Comlink.Switch
        ],
        strategy: :one_for_all,
        max_restarts: 0
      )

    Comlink.Wire.write(%{ready: true})
    read(port)
  end

  defp read(port) do
    case Comlink.Wire.read(port) do
      :eof ->
        :ok

      {:ok, line} ->
        case JSON.decode(line) do
          {:ok, %{"id" => _id} = request} ->
            GenServer.call(Comlink.Switch, {:dispatch, request}, 6_000)

          _ ->
            Comlink.Wire.write(%{error: "invalid request"})
        end

        read(port)
    end
  end
end
