defmodule Comlink.AdmissionTest do
  use ExUnit.Case, async: true

  test "a second boundary does not create another burst" do
    bucket = Comlink.Admission.new(2, 999)
    assert {:ok, bucket} = Comlink.Admission.take(bucket, 2, 999)
    assert {:ok, bucket} = Comlink.Admission.take(bucket, 2, 999)
    assert {:limited, bucket} = Comlink.Admission.take(bucket, 2, 1_000)
    assert {:limited, bucket} = Comlink.Admission.take(bucket, 2, 1_498)
    assert {:ok, _} = Comlink.Admission.take(bucket, 2, 1_499)
  end

  test "idle time never accumulates an unbounded burst" do
    bucket = Comlink.Admission.new(2, 0)
    assert {:ok, bucket} = Comlink.Admission.take(bucket, 2, 1_000_000)
    assert {:ok, bucket} = Comlink.Admission.take(bucket, 2, 1_000_000)
    assert {:limited, _} = Comlink.Admission.take(bucket, 2, 1_000_000)
  end
end

defmodule Comlink.CodecAdmissionTest do
  use ExUnit.Case, async: false

  @moduletag :codec
  @moduletag skip: is_nil(System.get_env("COMLINK_TEST_CODEC"))

  test "invalid codec work is charged and ordinary saturation preserves bounded cleanup" do
    codec = System.fetch_env!("COMLINK_TEST_CODEC")
    pid = start_supervised!({Comlink.Codec, codec})

    # Pin the allowance just before admission so wall-clock scheduling does
    # not make this a timing test. Validation uses the real Nex codec process.
    :sys.replace_state(pid, fn s ->
      put_in(s, [:budgets, :ordinary], {1_000, System.monotonic_time(:millisecond) + 60_000})
    end)

    assert %{"error" => "invalid circuit packet or transition"} =
             Comlink.Codec.check(%{op: "apply", packet: %{"type" => "say"}})

    assert {0, _} = :sys.get_state(pid).budgets.ordinary

    :sys.replace_state(pid, fn s ->
      put_in(s, [:budgets, :ordinary], {0, System.monotonic_time(:millisecond) + 60_000})
    end)

    assert %{"error" => "exchange rate exceeded"} =
             Comlink.Codec.check(%{op: "apply", packet: %{"type" => "say"}})

    assert %{"error" => "invalid circuit packet or transition"} =
             Comlink.Codec.check(%{op: "apply", packet: %{"type" => "hangup"}})

    assert {127_000, _} = :sys.get_state(pid).budgets.terminal

    :sys.replace_state(pid, fn s ->
      put_in(s, [:budgets, :terminal], {0, System.monotonic_time(:millisecond) + 60_000})
    end)

    assert %{"error" => "exchange rate exceeded"} =
             Comlink.Codec.check(%{op: "apply", packet: %{"type" => "hangup"}})
  end

  test "both call parties consume one ordinary allowance before codec and retain separate cleanup" do
    codec = start_supervised!({Comlink.Codec, System.fetch_env!("COMLINK_TEST_CODEC")})
    a = "mother00" <> String.duplicate("a", 120)
    b = "mother00" <> String.duplicate("b", 120)

    # Only the endpoints are needed to construct the Call's admission state.
    # The real codec rejects these deliberately invalid packets; Go MCP tests
    # separately establish signed, encrypted circuits and valid cleanup.
    state = %{"caller" => %{"number" => a}, "callee" => %{"number" => b}, "phase" => "accepted"}
    call = start_supervised!({Comlink.Call, state})
    freeze(call, [:ordinary], 2_000)
    freeze(codec, [:budgets, :ordinary], 10_000)

    assert %{"error" => "invalid circuit packet or transition"} =
             GenServer.call(call, {:packet, %{"type" => "say", "from" => a, "to" => b}})

    assert {1_000, _} = :sys.get_state(call).ordinary
    assert {9_000, _} = :sys.get_state(codec).budgets.ordinary

    # Preserve the balance but pin its timestamp before the next known
    # attempt. No assertion depends on requests outrunning a wall-clock rate.
    freeze(call, [:ordinary])
    freeze(codec, [:budgets, :ordinary])

    assert %{"error" => "invalid circuit packet or transition"} =
             GenServer.call(call, {:packet, %{"type" => "say", "from" => b, "to" => a}})

    assert {0, _} = :sys.get_state(call).ordinary
    assert {8_000, _} = :sys.get_state(codec).budgets.ordinary
    freeze(call, [:ordinary])
    codec_before_refusal = :sys.get_state(codec)

    assert %{"error" => "call rate exceeded"} =
             GenServer.call(call, {:packet, %{"type" => "say", "from" => a, "to" => b}})

    assert :sys.get_state(codec) == codec_before_refusal

    for {from, to} <- [{a, b}, {b, a}] do
      freeze(call, [:terminal, from])
      freeze(codec, [:budgets, :terminal])

      assert %{"error" => "invalid circuit packet or transition"} =
               GenServer.call(call, {:packet, %{"type" => "hangup", "from" => from, "to" => to}})

      assert {3_000, _} = :sys.get_state(call).terminal[from]
      assert {0, _} = :sys.get_state(call).ordinary
    end

    # Exhausting A's terminal reserve cannot debit B's reserve or reach the
    # codec. B can still submit a cleanup packet for validation afterward.
    freeze(call, [:terminal, a], 0)
    codec_before_refusal = :sys.get_state(codec)

    assert %{"error" => "call rate exceeded"} =
             GenServer.call(call, {:packet, %{"type" => "hangup", "from" => a, "to" => b}})

    assert :sys.get_state(codec) == codec_before_refusal
    freeze(call, [:terminal, b])

    assert %{"error" => "invalid circuit packet or transition"} =
             GenServer.call(call, {:packet, %{"type" => "hangup", "from" => b, "to" => a}})

    assert {2_000, _} = :sys.get_state(call).terminal[b]
    assert :sys.get_state(call).nex == state
  end

  test "invalid dials consume their session allowance before codec without consuming cleanup or peers" do
    codec = start_supervised!({Comlink.Codec, System.fetch_env!("COMLINK_TEST_CODEC")})
    switch = start_supervised!({Comlink.Switch, []})
    a = "mother00" <> String.duplicate("a", 120)
    b = "mother00" <> String.duplicate("b", 120)

    for {session, number} <- [{"session-a", a}, {"session-b", b}] do
      assert %{"result" => %{"registered" => ^number}} =
               GenServer.call(switch, %{
                 "op" => "register",
                 "session" => session,
                 "credential" => %{"number" => number}
               })
    end

    request = %{
      "op" => "packet",
      "session" => "session-a",
      "epoch" => "bound-session-epoch",
      "packet" => %{
        "type" => "dial",
        "from" => a,
        "to" => b,
        "call" => String.duplicate("c", 64),
        "epoch" => "bound-session-epoch"
      }
    }

    freeze(switch, [:budgets, "session-a", :ordinary], 2_000)
    freeze(codec, [:budgets, :ordinary], 10_000)

    for remaining <- [1_000, 0] do
      freeze(switch, [:budgets, "session-a", :ordinary])
      freeze(codec, [:budgets, :ordinary])

      assert %{"error" => "invalid circuit packet or transition"} =
               GenServer.call(switch, request)

      assert {^remaining, _} = :sys.get_state(switch).budgets["session-a"].ordinary
    end

    freeze(switch, [:budgets, "session-a", :ordinary])
    codec_before_refusal = :sys.get_state(codec)
    assert %{"error" => "session rate exceeded"} = GenServer.call(switch, request)
    assert :sys.get_state(codec) == codec_before_refusal
    assert :sys.get_state(switch).calls == %{}
    freeze(switch, [:budgets, "session-a", :terminal])

    assert %{"error" => "circuit closed or missing"} =
             GenServer.call(switch, put_in(request, ["packet", "type"], "hangup"))

    assert {3_000, _} = :sys.get_state(switch).budgets["session-a"].terminal
    freeze(switch, [:budgets, "session-b", :ordinary], 1_000)

    peer_request = %{
      request
      | "session" => "session-b",
        "packet" => %{request["packet"] | "from" => b, "to" => a}
    }

    assert %{"error" => "invalid circuit packet or transition"} =
             GenServer.call(switch, peer_request)

    assert {0, _} = :sys.get_state(switch).budgets["session-b"].ordinary
  end

  defp freeze(pid, path, remaining \\ nil) do
    :sys.replace_state(pid, fn state ->
      {current, _} = get_in(state, path)
      balance = if is_nil(remaining), do: current, else: remaining
      put_in(state, path, {balance, System.monotonic_time(:millisecond) + 60_000})
    end)
  end
end

defmodule Comlink.CodecParallelTest do
  use ExUnit.Case, async: false
  @moduletag skip: is_nil(System.get_env("COMLINK_TEST_CODEC"))
  test "a stalled codec partition does not hold another partition" do
    old = System.get_env("COMLINK_CODEC_WORKERS")
    System.put_env("COMLINK_CODEC_WORKERS", "2")

    on_exit(fn ->
      if old,
        do: System.put_env("COMLINK_CODEC_WORKERS", old),
        else: System.delete_env("COMLINK_CODEC_WORKERS")
    end)

    codec = start_supervised!({Comlink.Codec, System.fetch_env!("COMLINK_TEST_CODEC")})
    worker = elem(:sys.get_state(codec).workers, 0)

    keys =
      for index <- 0..1 do
        Enum.find(1..100, fn n -> :erlang.phash2(Integer.to_string(n), 2) == index end)
        |> Integer.to_string()
      end

    :sys.suspend(worker)

    slow =
      Task.async(fn ->
        Comlink.Codec.check(%{op: "apply", packet: %{"type" => "say", "call" => hd(keys)}})
      end)

    try do
      assert %{"error" => "invalid circuit packet or transition"} =
               Comlink.Codec.check(%{
                 op: "apply",
                 packet: %{"type" => "say", "call" => List.last(keys)}
               })

      assert Task.yield(slow, 20) == nil
    after
      :sys.resume(worker)
    end

    assert %{"error" => "invalid circuit packet or transition"} = Task.await(slow)
  end
end
