defmodule Comlink.FariActorsTest do
  use ExUnit.Case, async: false
  import ExUnit.CaptureIO

  @fari_dir Path.expand("fari", __DIR__)
  @modules [
    :comlink_fari_circuit_handshake,
    :comlink_fari_multi_call_routing,
    :comlink_fari_terminal_cleanup
  ]

  setup_all do
    for mod <- @modules do
      erl_path = Path.join(@fari_dir, "#{mod}.erl")
      assert File.exists?(erl_path), "missing compiled Fari OTP module #{erl_path}"

      {:ok, ^mod, binary, []} =
        :compile.file(String.to_charlist(erl_path), [
          :binary,
          :warnings_as_errors,
          :return_errors,
          :return_warnings
        ])

      {:module, ^mod} = :code.load_binary(mod, String.to_charlist(erl_path), binary)
    end

    :ok
  end

  test "every compiled Fari OTP module implements gen_server cleanly" do
    for mod <- @modules do
      attrs = mod.module_info(:attributes)
      behaviours = Keyword.get_values(attrs, :behaviour) |> List.flatten()
      assert :gen_server in behaviours

      exports = mod.module_info(:exports)
      assert {:run, 0} in exports
      assert {:init, 1} in exports
      assert {:handle_call, 3} in exports
      assert {:handle_cast, 2} in exports
    end
  end

  test "circuit handshake oracle verifies per-sender replay isolation and Switch parity" do
    receipts = run_oracle(:comlink_fari_circuit_handshake)

    assert receipts == [
             {:t_dial, :echo, "dial"},
             {:t_replay, :refer, "replay"},
             {:t_peer, :echo, "dial"},
             {:t_ack, :echo, "accept"}
           ]

    # Mirror endpoint registration and lifecycle in Comlink.Switch.
    Comlink.Limits.load!()
    {:ok, state} = Comlink.Switch.init(nil)

    {:reply, %{"result" => %{"registered" => "num-caller", "max_calls" => 1}}, state} =
      Comlink.Switch.handle_call(
        %{
          "op" => "register",
          "session" => "s-caller",
          "credential" => %{"number" => "num-caller"}
        },
        nil,
        state
      )

    {:reply, %{"result" => %{"registered" => "num-callee", "max_calls" => 2}}, state} =
      Comlink.Switch.handle_call(
        %{
          "op" => "register",
          "session" => "s-callee",
          "credential" => %{"number" => "num-callee"},
          "max_calls" => 2
        },
        nil,
        state
      )

    assert {:reply, %{"result" => %{online: true}}, state} =
             Comlink.Switch.handle_call(%{"op" => "whois", "number" => "num-callee"}, nil, state)

    assert {:reply, %{"result" => %{}}, _} =
             Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "s-caller"}, nil, state)
  end

  test "multi-call routing oracle preserves await order and per-circuit history" do
    receipts = run_oracle(:comlink_fari_multi_call_routing)

    assert receipts == [
             {:t_c, :echo, "gamma"},
             {:t_b, :echo, "beta"},
             {:t_a, :echo, "alpha"},
             {:t_c_cross, :echo, "beta"},
             {:t_a_dup, :refer, "dup"}
           ]

    # Confirm Comlink.Switch accepts a hub with max_calls=3 and cleans up all calls on disconnect.
    Comlink.Limits.load!()
    {:ok, empty} = Comlink.Switch.init(nil)

    {:reply, %{"result" => %{"registered" => "hub", "max_calls" => 3}}, state} =
      Comlink.Switch.handle_call(
        %{
          "op" => "register",
          "session" => "s-hub",
          "credential" => %{"number" => "hub"},
          "max_calls" => 3
        },
        nil,
        empty
      )

    actors = for _ <- 1..3, do: spawn(fn -> receive do :stop -> :ok end end)
    mons = Enum.map(actors, &Process.monitor/1)

    state = %{
      state
      | sessions:
          Map.merge(state.sessions, %{
            "sa" => %{"number" => "a"},
            "sb" => %{"number" => "b"},
            "sc" => %{"number" => "c"}
          }),
        numbers: Map.merge(state.numbers, %{"a" => "sa", "b" => "sb", "c" => "sc"}),
        calls: %{
          "ca" => %{pid: Enum.at(actors, 0), ref: Enum.at(mons, 0), from: "hub", to: "a"},
          "cb" => %{pid: Enum.at(actors, 1), ref: Enum.at(mons, 1), from: "hub", to: "b"},
          "cc" => %{pid: Enum.at(actors, 2), ref: Enum.at(mons, 2), from: "hub", to: "c"}
        },
        busy: %{
          "hub" => MapSet.new(["ca", "cb", "cc"]),
          "a" => MapSet.new(["ca"]),
          "b" => MapSet.new(["cb"]),
          "c" => MapSet.new(["cc"])
        },
        monitors: %{
          Enum.at(mons, 0) => "ca",
          Enum.at(mons, 1) => "cb",
          Enum.at(mons, 2) => "cc"
        }
    }

    output =
      capture_io(fn ->
        {:reply, %{"result" => %{}}, next} =
          Comlink.Switch.handle_call(%{"op" => "disconnect", "session" => "s-hub"}, nil, state)

        send(self(), {:after_disconnect, next})
      end)

    assert output =~ "ca"
    assert output =~ "cb"
    assert output =~ "cc"
    assert_receive {:after_disconnect, next}
    assert next.calls == %{}
    assert next.busy == %{}
  end

  test "terminal cleanup oracle aligns with Comlink.Admission ordinary/terminal separation" do
    receipts = run_oracle(:comlink_fari_terminal_cleanup)

    assert receipts == [
             {:t_a_open, :echo, "open"},
             {:t_b_open, :echo, "open"},
             {:t_a_dup, :which, "retry"},
             {:t_a_close, :refer, "closed"},
             {:t_b_close, :refer, "closed"},
             {:t_a_close_again, :refer, "already_closed"}
           ]

    # Verify Comlink.Admission keeps ordinary and terminal traffic classified separately.
    assert Comlink.Admission.class(%{"type" => "say"}) == :ordinary
    assert Comlink.Admission.class(%{"type" => "hangup"}) == :terminal
    assert Comlink.Admission.class(%{"type" => "reject"}) == :terminal

    ordinary = Comlink.Admission.new(1, 1_000)
    terminal = Comlink.Admission.new(1, 1_000)
    assert {:ok, ordinary} = Comlink.Admission.take(ordinary, 1, 1_000)
    assert {:limited, _} = Comlink.Admission.take(ordinary, 1, 1_000)
    assert {:ok, _} = Comlink.Admission.take(terminal, 1, 1_000)
  end

  test "compiled Fari actor gen_server enforces live OTP call contract and sender isolation" do
    {:ok, sender_a} = :gen_server.start_link(:comlink_fari_circuit_handshake, :caller, [])
    {:ok, sender_b} = :gen_server.start_link(:comlink_fari_circuit_handshake, :peer_caller, [])
    {:ok, endpoint} = :gen_server.start_link(:comlink_fari_circuit_handshake, :endpoint, [])

    on_exit(fn ->
      for pid <- [sender_a, sender_b, endpoint], Process.alive?(pid) do
        :gen_server.stop(pid)
      end
    end)

    word = encode_fari_ascii("ping")

    assert {:ok, {:echo, ^word}} =
             :gen_server.call(sender_a, {:send, endpoint, :say, word})

    assert {:ok, {:refer, replay_tokens}} =
             :gen_server.call(sender_a, {:send, endpoint, :say, word})

    assert decode_fari_ascii(replay_tokens) == "replay"

    assert {:ok, {:echo, ^word}} =
             :gen_server.call(sender_b, {:send, endpoint, :say, word})

    # Empty word or unknown request is rejected cleanly by the gen_server.
    assert {:error, :invalid_request} = :gen_server.call(sender_a, {:send, endpoint, :say, []})
    assert {:error, :invalid_request} = :gen_server.call(sender_a, :unexpected)
  end

  test "checked-in .erl modules match faric erlang output when faric is available" do
    case locate_faric() do
      nil ->
        :ok

      faric ->
        tmp_dir = Path.join(System.tmp_dir!(), "comlink_fari_check_#{System.unique_integer([:positive])}")
        File.mkdir_p!(tmp_dir)
        on_exit(fn -> File.rm_rf(tmp_dir) end)

        for mod <- @modules do
          fari_path = Path.join(@fari_dir, "#{mod}.fari")
          erl_path = Path.join(@fari_dir, "#{mod}.erl")
          out_path = Path.join(tmp_dir, "#{mod}.erl")

          {check_out, 0} = System.cmd(faric, ["check", fari_path], stderr_to_stdout: true)
          assert check_out =~ "OK"

          {_emit_out, 0} =
            System.cmd(faric, ["erlang", "-o", out_path, fari_path], stderr_to_stdout: true)

          assert File.read!(out_path) == File.read!(erl_path),
                 "#{erl_path} is out of date with #{fari_path}; recompile with faric erlang"
        end
    end
  end

  defp run_oracle(mod), do: decode_receipts(apply(mod, :run, []))

  defp decode_receipts(receipts) do
    Enum.map(receipts, fn {ticket, {kind, tokens}} ->
      {ticket, kind, decode_fari_ascii(tokens)}
    end)
  end

  defp decode_fari_ascii(tokens) do
    tokens
    |> Enum.chunk_every(2)
    |> Enum.map(fn [hi, lo] -> hi * 16 + lo end)
    |> IO.iodata_to_binary()
  end

  defp encode_fari_ascii(str) do
    for <<byte <- str>>, reduce: [] do
      acc -> acc ++ [div(byte, 16), rem(byte, 16)]
    end
  end

  defp locate_faric do
    candidate = Path.expand("../../../fari/bin/faric", __DIR__)

    cond do
      File.regular?(candidate) -> candidate
      path = System.find_executable("faric") -> path
      true -> nil
    end
  end
end
