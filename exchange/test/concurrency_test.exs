defmodule Comlink.SwitchConcurrencyTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureIO

  test "disconnect fences late completion and touches only its circuit queue" do
    {:ok, empty} = Comlink.Switch.init(nil)

    actor =
      spawn(fn ->
        receive do
          :stop -> :ok
        end
      end)

    ref = make_ref()
    other = make_ref()
    tag = make_ref()

    state = %{
      empty
      | sessions: %{"sa" => %{"number" => "a"}, "sb" => %{"number" => "b"}},
        numbers: %{"a" => "sa", "b" => "sb"},
        calls: %{"c" => %{pid: actor, from: "a", to: "b"}},
        busy: %{"a" => "c", "b" => "c"},
        pending: %{ref => {{self(), tag}, "c"}, other => {{self(), make_ref()}, "unrelated"}},
        pending_calls: %{"c" => MapSet.new([ref]), "unrelated" => MapSet.new([other])}
    }

    output =
      capture_io(fn ->
        {:reply, %{"result" => %{}}, next} =
          Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "sa"}, nil, state)

        send(self(), {:next, next})
      end)

    assert output =~ "closed"
    assert_receive {^tag, %{"error" => "circuit closed"}}
    assert_receive {:next, next}
    refute Map.has_key?(next.pending, ref)
    assert Map.has_key?(next.pending, other)
    refute Map.has_key?(next.calls, "c")
    refute Map.has_key?(next.busy, "b")

    late =
      {:forwarded, ref, %{"result" => %{"id" => "c", "phase" => "accepted"}},
       %{"type" => "say", "call" => "c"}, "sb"}

    assert capture_io(fn -> assert {:noreply, ^next} = Comlink.Switch.handle_info(late, next) end) ==
             ""
  end

  test "disconnect demonitors active call so delayed DOWN cannot kill a later call" do
    {:ok, empty} = Comlink.Switch.init(nil)

    actor =
      spawn(fn ->
        receive do
          :stop -> :ok
        end
      end)

    mon = Process.monitor(actor)

    state = %{
      empty
      | sessions: %{"sa" => %{"number" => "a"}, "sb" => %{"number" => "b"}},
        numbers: %{"a" => "sa", "b" => "sb"},
        calls: %{"c" => %{pid: actor, ref: mon, from: "a", to: "b"}},
        busy: %{"a" => "c", "b" => "c"},
        monitors: %{mon => "c"}
    }

    capture_io(fn ->
      {:reply, %{"result" => %{}}, next} =
        Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "sa"}, nil, state)

      refute Map.has_key?(next.monitors, mon)
      # Simulate a newer unrelated call reusing the same id; stale DOWN must be ignored.
      next_with_new_call = %{next | calls: %{"c" => %{pid: self(), ref: make_ref(), from: "x", to: "y"}}}
      {:noreply, after_down} = Comlink.Switch.handle_info({:DOWN, mon, :process, actor, :shutdown}, next_with_new_call)
      assert Map.has_key?(after_down.calls, "c")
    end)
  end

  test "disconnect closes all concurrent active calls for a multi-call endpoint" do
    {:ok, empty} = Comlink.Switch.init(nil)

    actor1 = spawn(fn -> receive do :stop -> :ok end end)
    actor2 = spawn(fn -> receive do :stop -> :ok end end)
    mon1 = Process.monitor(actor1)
    mon2 = Process.monitor(actor2)

    state = %{
      empty
      | sessions: %{"sa" => %{"number" => "a"}, "sb" => %{"number" => "b"}, "sc" => %{"number" => "c"}},
        numbers: %{"a" => "sa", "b" => "sb", "c" => "sc"},
        max_calls: %{"a" => 4, "b" => 1, "c" => 1},
        calls: %{
          "call1" => %{pid: actor1, ref: mon1, from: "a", to: "b"},
          "call2" => %{pid: actor2, ref: mon2, from: "a", to: "c"}
        },
        busy: %{
          "a" => MapSet.new(["call1", "call2"]),
          "b" => MapSet.new(["call1"]),
          "c" => MapSet.new(["call2"])
        },
        monitors: %{mon1 => "call1", mon2 => "call2"}
    }

    output =
      capture_io(fn ->
        {:reply, %{"result" => %{}}, next} =
          Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "sa"}, nil, state)

        send(self(), {:next, next})
      end)

    assert output =~ "call1"
    assert output =~ "call2"
    assert_receive {:next, next}
    refute Map.has_key?(next.calls, "call1")
    refute Map.has_key?(next.calls, "call2")
    refute Map.has_key?(next.busy, "a")
    refute Map.has_key?(next.busy, "b")
    refute Map.has_key?(next.busy, "c")
    refute Map.has_key?(next.max_calls, "a")
  end

  test "register honors max_calls up to 128 and rejects >128" do
    {:ok, s} = Comlink.Switch.init(nil)
    Comlink.Limits.load!()

    assert {:reply, %{"result" => %{"registered" => "num-128", "max_calls" => 128}}, s} =
             Comlink.Switch.handle_call(
               %{"op" => "register", "session" => "s128", "credential" => %{"number" => "num-128"}, "max_calls" => 128},
               nil,
               s
             )

    assert s.max_calls["num-128"] == 128

    assert {:reply, %{"error" => "invalid max_calls"}, _} =
             Comlink.Switch.handle_call(
               %{"op" => "register", "session" => "s129", "credential" => %{"number" => "num-129"}, "max_calls" => 129},
               nil,
               s
             )
  end

  test "registered listener stays online across idle ticks until explicit disconnect" do
    {:ok, s} = Comlink.Switch.init(nil)
    Comlink.Limits.load!()

    {:reply, %{"result" => _}, s} =
      Comlink.Switch.handle_call(
        %{"op" => "register", "session" => "idle-listener", "credential" => %{"number" => "num-listen"}, "max_calls" => 128},
        nil,
        s
      )

    assert {:reply, %{"result" => %{online: true}}, s} =
             Comlink.Switch.handle_call(%{"op" => "whois", "number" => "num-listen"}, nil, s)

    assert {:reply, %{"result" => %{}}, s} =
             Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "idle-listener"}, nil, s)

    refute Map.has_key?(s.sessions, "idle-listener")
    refute Map.has_key?(s.numbers, "num-listen")
    refute Map.has_key?(s.max_calls, "num-listen")
    assert {:reply, %{"result" => %{online: false}}, _} =
             Comlink.Switch.handle_call(%{"op" => "whois", "number" => "num-listen"}, nil, s)
  end
end

defmodule Comlink.WireTest do
  use ExUnit.Case, async: true

  test "binary frames preserve Unicode JSON bytes and input order" do
    port = make_ref()
    first = JSON.encode!(%{id: 1, label: "γειά 🌎"})
    second = JSON.encode!(%{id: 2})
    send(self(), {port, {:data, {:eol, first}}})
    send(self(), {port, {:data, {:eol, second}}})
    send(self(), {port, :eof})
    assert {:ok, ^first} = Comlink.Wire.read(port)
    assert {:ok, ^second} = Comlink.Wire.read(port)
    assert :eof = Comlink.Wire.read(port)
  end

  test "an oversized frame fails closed instead of dispatching a partial request" do
    port = make_ref()
    send(self(), {port, {:data, {:noeol, String.duplicate("x", 262_144)}}})
    assert catch_exit(Comlink.Wire.read(port)) == :oversized_bridge_frame
  end
end
